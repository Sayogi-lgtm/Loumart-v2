<?php

declare(strict_types=1);

if (PHP_SAPI === 'cli-server') {
    $requestPath = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
    $staticFile = __DIR__ . $requestPath;
    if ($requestPath !== '/' && is_file($staticFile)) {
        return false;
    }
}

ini_set('session.use_strict_mode', '1');
ini_set('session.use_only_cookies', '1');
session_name('loumart_session');
$sessionSeconds = 24 * 60 * 60; // 24 jam (jadi kalau tutup aplikasi lewat waktu yang ditentukan bakal keluar dari akun)

ini_set('session.cookie_lifetime', (string)$sessionSeconds);
ini_set('session.gc_maxlifetime', (string)$sessionSeconds);

session_set_cookie_params([
    'lifetime' => $sessionSeconds,
    'path' => '/',
    'domain' => '',
    'secure' => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off',
    'httponly' => true,
    'samesite' => 'Lax',
]);
session_start();
session_regenerate_id(false);

$rootPath = dirname(__DIR__);
require_once $rootPath . '/vendor/autoload.php';

spl_autoload_register(static function (string $class): void {
    $prefix = 'App\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }

    $relativeClass = substr($class, strlen($prefix));
    $file = dirname(__DIR__) . '/app/' . str_replace('\\', DIRECTORY_SEPARATOR, $relativeClass) . '.php';

    if (is_file($file)) {
        require $file;
    }
});

$appConfig = require $rootPath . '/config/app.php';
date_default_timezone_set($appConfig['timezone']);
require_once $rootPath . '/config/database.php';

use App\Core\Request;
use App\Core\Response;
use App\Core\Router;
use App\Controllers\AuthController;
use App\Controllers\PesananController;
use App\Controllers\ProdukController;
use App\Controllers\StoreController;
use App\Controllers\ViewController;
use App\Models\PesananModel;
use App\Models\ProdukModel;
use App\Models\StoreModel;
use App\Services\HitungService;
use App\Services\GoogleAuthService;
use App\Services\ValidasiService;
use App\Services\EmailOtpService;

$request = new Request();
if ($request->method() === 'GET' && rtrim($request->path(), '/') === '/api/health') {
    Response::json(['status' => 'ok', 'app' => $appConfig['app_name'], 'php' => PHP_VERSION]);
}
$router = new Router();
$db = getDatabaseConnection();
$products = new ProdukModel($db);
$orders = new PesananModel($db);
$store = new StoreModel($db);
$validator = new ValidasiService($products, $appConfig);
$calculator = new HitungService($appConfig);
$googleAuth = new GoogleAuthService((string)($appConfig['google_client_id'] ?? ''));
$emailOtp = new EmailOtpService($appConfig['mail'] ?? []);
$authController = new AuthController($db, $googleAuth, $emailOtp, (string)($appConfig['google_client_id'] ?? ''));
$productController = new ProdukController($products, $validator);
$orderController = new PesananController($orders, $products, $validator, $calculator);
$storeController = new StoreController($store);
$viewController = new ViewController();

$router->get('/', [$viewController, 'buyer']);
$router->get('/seller', [$viewController, 'seller']);
$router->get('/api/health', static fn() => Response::json(['status'=>'ok','app'=>$appConfig['app_name'],'php'=>PHP_VERSION]));
$router->post('/api/auth/google', fn() => $authController->googleLogin($request));
$router->post('/api/auth/verify-email-code', fn() => $authController->verifyEmailCode($request));
$router->post('/api/auth/resend-email-code', fn() => $authController->resendEmailCode());
$router->get('/api/auth/config', fn() => $authController->config());
$router->get('/api/auth/me', fn() => $authController->me($request));
$router->post('/api/auth/logout', fn() => $authController->logout());
$router->get('/api/produk', [$productController, 'index']);
$router->post('/api/produk', fn() => $productController->store($request));
$router->put('/api/produk/{id}', fn(string $id) => $productController->update($id, $request));
$router->patch('/api/produk/{id}', fn(string $id) => $productController->update($id, $request));
$router->delete('/api/produk/{id}', fn(string $id) => $productController->destroy($id, $request));
$router->patch('/api/produk/{id}/restock', fn(string $id) => $productController->quickRestock($request, (int)$id));
$router->get('/api/pesanan', fn() => $orderController->index($request));
$router->post('/api/pesanan', fn() => $orderController->store($request));
$router->get('/api/pesanan/{id}', fn(string $id) => $orderController->show($id, $request));
$router->patch('/api/pesanan/{id}/status', fn(string $id) => $orderController->updateStatus($id, $request));
$router->put('/api/pesanan/{id}/status', fn(string $id) => $orderController->updateStatus($id, $request));
$router->get('/api/store', [$storeController, 'index']);
$router->put('/api/store/hero', fn() => $storeController->updateHero($request));
$router->patch('/api/store/hero', fn() => $storeController->updateHero($request));
$router->put('/api/store/banners', fn() => $storeController->updateBanners($request));
$router->patch('/api/store/banners', fn() => $storeController->updateBanners($request));
$router->post('/api/upload', fn() => $storeController->uploadImage($request));

try {
    $router->dispatch($request);
} catch (Throwable $exception) {
    error_log($exception->__toString());
    if (str_starts_with($request->path(), '/api/')) Response::error('Terjadi kesalahan pada server.', 500);
    http_response_code(500);
    echo 'Terjadi kesalahan pada server.';
}
