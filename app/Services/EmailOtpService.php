<?php
declare(strict_types=1);

namespace App\Services;

use PHPMailer\PHPMailer\Exception;
use PHPMailer\PHPMailer\PHPMailer;
use RuntimeException;

final class EmailOtpService
{
    public function __construct(private array $config) {}

    public function send(string $email, string $name, string $code): void
    {
        foreach (['host', 'username', 'password', 'from_email'] as $key) {
            if (trim((string)($this->config[$key] ?? '')) === '') {
                throw new RuntimeException('Pengiriman kode verifikasi belum dikonfigurasi. Hubungi administrator.');
            }
        }

        $mail = new PHPMailer(true);
        try {
            $mail->isSMTP();
            $mail->Host = (string)$this->config['host'];
            $mail->SMTPAuth = true;
            $mail->Username = (string)$this->config['username'];
            $mail->Password = (string)$this->config['password'];
            $mail->SMTPSecure = PHPMailer::ENCRYPTION_STARTTLS;
            $mail->Port = (int)($this->config['port'] ?? 587);
            $mail->CharSet = 'UTF-8';
            $mail->setFrom((string)$this->config['from_email'], (string)($this->config['from_name'] ?? 'LouMart'));
            $mail->addAddress($email, $name);
            $mail->isHTML(true);
            $mail->Subject = 'Kode verifikasi login LouMart';
            $escapedName = htmlspecialchars($name, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
            $mail->Body = '<div style="font-family:Arial,sans-serif;max-width:520px;margin:auto;color:#352014">'
                . '<h2>Verifikasi login LouMart</h2><p>Halo ' . $escapedName . ',</p>'
                . '<p>Masukkan kode berikut untuk menyelesaikan login:</p>'
                . '<p style="font-size:32px;font-weight:bold;letter-spacing:8px;padding:16px;background:#fff7ed;text-align:center">'
                . htmlspecialchars($code, ENT_QUOTES, 'UTF-8') . '</p>'
                . '<p>Kode berlaku selama 10 menit. Jangan bagikan kode ini kepada siapa pun.</p>'
                . '<p>Jika Anda tidak merasa melakukan login, abaikan email ini.</p></div>';
            $mail->AltBody = "Kode verifikasi login LouMart: {$code}. Kode berlaku selama 10 menit. Jangan bagikan kode ini.";
            $mail->send();
        } catch (Exception $exception) {
            error_log('LouMart OTP mail failure: ' . $mail->ErrorInfo);
            throw new RuntimeException('Email kode verifikasi gagal dikirim. Periksa konfigurasi SMTP lalu coba lagi.');
        }
    }
}
