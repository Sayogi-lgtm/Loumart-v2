<?php
declare(strict_types=1);

namespace App\Controllers;

use App\Core\Request;
use App\Core\Response;
use App\Models\UserModel;
use App\Services\EmailOtpService;
use App\Services\GoogleAuthService;
use PDO;
use PDOException;
use Throwable;

final class AuthController
{
    private UserModel $users;

    public function __construct(
        PDO $db,
        private GoogleAuthService $googleAuth,
        private EmailOtpService $emailOtp,
        private string $googleClientId
    ) {
        $this->users = new UserModel($db);
    }

    public function googleLogin(Request $req): never
    {
        $data = $req->input();
        $context = $data['context'] ?? null;
        if (!in_array($context, ['buyer', 'seller'], true)) {
            Response::error('Konteks login tidak valid.', 422);
        }

        $credential = $data['credential'] ?? null;
        if (!is_string($credential) || trim($credential) === '') {
            Response::error('Token Google wajib dikirim.', 422);
        }

        try {
            $profile = $this->googleAuth->verifyCredential($credential);
        } catch (Throwable $exception) {
            Response::error($exception->getMessage() ?: 'Verifikasi Google gagal.', 401);
        }

        try {
            $user = $this->users->findByGoogleSub($profile['sub']);
            if ($user === null) {
                $user = $this->users->findByEmail($profile['email']);
                if ($user !== null) {
                    if (!empty($user['google_sub']) && !hash_equals((string)$user['google_sub'], $profile['sub'])) {
                        Response::error('Akun LouMart ini sudah terhubung ke akun Google lain.', 409);
                    }
                    if (empty($user['google_sub']) && !$this->users->linkGoogleSub((int)$user['id'], $profile['sub'])) {
                        $user = $this->users->findByGoogleSub($profile['sub']);
                        if ($user === null) {
                            Response::error('Akun Google tidak dapat ditautkan. Silakan coba lagi.', 409);
                        }
                    } else {
                        $user = $this->users->findByGoogleSub($profile['sub']) ?? $user;
                    }
                } elseif ($context === 'seller') {
                    Response::error('Akun penjual belum terdaftar. Hubungi admin LouMart.', 403);
                } else {
                    $user = $this->users->createGoogleBuyer($profile['name'], $profile['email'], $profile['sub']);
                }
            }
        } catch (PDOException) {
            // A concurrent first login may win the unique email/google_sub insert.
            $user = $this->users->findByGoogleSub($profile['sub']);
            if ($user === null) {
                Response::error('Akun Google tidak dapat ditautkan. Silakan coba lagi.', 409);
            }
        }

        if (($context === 'seller' && ($user['role'] ?? null) !== 'seller')) {
            Response::error('Akses ditolak: akun Google ini bukan akun penjual.', 403);
        }
        if (($context === 'buyer' && ($user['role'] ?? null) !== 'buyer')) {
            Response::error('Akses ditolak: akun Google ini bukan akun pembeli.', 403);
        }

        $this->sendLoginCode($user);
    }

    public function verifyEmailCode(Request $req): never
    {
        $challenge = $_SESSION['email_otp'] ?? null;
        if (!is_array($challenge) || !is_array($challenge['user'] ?? null)) {
            Response::error('Sesi verifikasi tidak ditemukan. Silakan login kembali.', 410);
        }
        if ((int)($challenge['expires_at'] ?? 0) < time()) {
            unset($_SESSION['email_otp']);
            Response::error('Kode verifikasi sudah kedaluwarsa. Silakan login kembali.', 410);
        }
        if ((int)($challenge['attempts_left'] ?? 0) <= 0) {
            unset($_SESSION['email_otp']);
            Response::error('Batas percobaan kode terlampaui. Silakan login kembali.', 429);
        }

        $code = trim((string)($req->input()['code'] ?? ''));
        if (!preg_match('/^\d{6}$/', $code) || !hash_equals((string)$challenge['code_hash'], hash('sha256', $code))) {
            $_SESSION['email_otp']['attempts_left'] = (int)$challenge['attempts_left'] - 1;
            Response::error('Kode verifikasi salah. Sisa percobaan: ' . $_SESSION['email_otp']['attempts_left'] . '.', 401);
        }

        $user = $challenge['user'];
        unset($_SESSION['email_otp']);
        $this->startUserSession($user);
        Response::json(['user' => $this->publicUser($user)]);
    }

    public function resendEmailCode(): never
    {
        $challenge = $_SESSION['email_otp'] ?? null;
        if (!is_array($challenge) || !is_array($challenge['user'] ?? null)) {
            Response::error('Sesi verifikasi tidak ditemukan. Silakan login kembali.', 410);
        }
        $wait = 60 - (time() - (int)($challenge['sent_at'] ?? 0));
        if ($wait > 0) {
            Response::error("Tunggu {$wait} detik sebelum meminta kode baru.", 429);
        }
        $this->sendLoginCode($challenge['user']);
    }

    private function sendLoginCode(array $user): never
    {
        $email = strtolower(trim((string)($user['email'] ?? '')));
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            Response::error('Alamat email akun tidak valid. Hubungi administrator.', 422);
        }

        $code = str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
        try {
            $this->emailOtp->send($email, (string)($user['name'] ?? 'Pengguna LouMart'), $code);
        } catch (Throwable $exception) {
            Response::error($exception->getMessage() ?: 'Email kode verifikasi gagal dikirim.', 503);
        }

        $_SESSION['email_otp'] = [
            'user' => $user,
            'code_hash' => hash('sha256', $code),
            'expires_at' => time() + 600,
            'sent_at' => time(),
            'attempts_left' => 5,
        ];
        session_regenerate_id(true);
        Response::json([
            'challenge' => 'email_otp',
            'email' => $this->maskEmail($email),
            'expires_in' => 600,
        ]);
    }

    private function maskEmail(string $email): string
    {
        [$local, $domain] = explode('@', $email, 2);
        return substr($local, 0, 1) . str_repeat('*', max(2, min(8, strlen($local) - 1))) . '@' . $domain;
    }

    public function config(): never
    {
        Response::json(['google_client_id' => $this->googleClientId]);
    }

    public function me(Request $req): never
    {
        $user = $req->user();
        if (!$user) Response::error('Belum login.', 401);
        Response::json(['user' => $this->publicUser($user)]);
    }

    public function logout(): never
    {
        $_SESSION = [];
        if (session_status() === PHP_SESSION_ACTIVE) {
            $params = session_get_cookie_params();
            setcookie(session_name(), '', [
                'expires' => time() - 42000,
                'path' => $params['path'],
                'domain' => $params['domain'],
                'secure' => $params['secure'],
                'httponly' => $params['httponly'],
                'samesite' => $params['samesite'] ?? 'Lax',
            ]);
            session_destroy();
        }
        Response::json(['message' => 'Berhasil logout.']);
    }

    private function startUserSession(array $user): void
    {
        session_regenerate_id(true);
        $_SESSION['user'] = $this->publicUser($user);
        $_SESSION['auth_provider'] = 'google';
    }

    private function publicUser(array $user): array
    {
        unset($user['password_hash'], $user['google_sub']);
        return $user;
    }
}
