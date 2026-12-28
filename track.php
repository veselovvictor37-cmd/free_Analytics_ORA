<?php
declare(strict_types=1);

/**
 * ЯДРО ТРЕКЕРА АНАЛИТИКИ ORA ANALYTICS
 * Собирает статистику посещений, скролл, ОС и фильтрует ботов без использования куки.
 */

// === [НАСТРОЙКА ПУТЕЙ]: По умолчанию база создается на уровень выше папки сайта (public_html) ===
// Если на вашем хостинге другая структура папок — измените путь в строке ниже:
const STATS_DB_DIR  = __DIR__ . '/../analytics_data';
const STATS_DB_FILE = STATS_DB_DIR . '/stats.sqlite';

function stats_db(): PDO
{
    static $pdo = null;
    if ($pdo instanceof PDO) {
        return $pdo;
    }
    if (!is_dir(STATS_DB_DIR)) {
        mkdir(STATS_DB_DIR, 0750, true);
    }

    $pdo = new PDO('sqlite:' . STATS_DB_FILE, null, null, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]);
    $pdo->exec('PRAGMA journal_mode = WAL;');
    $pdo->exec('PRAGMA busy_timeout = 3000;');
    $pdo->exec("
        CREATE TABLE IF NOT EXISTS visits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            token TEXT NOT NULL UNIQUE,
            ip TEXT NOT NULL,
            path TEXT NOT NULL,
            referrer TEXT NOT NULL DEFAULT '',
            user_agent TEXT NOT NULL DEFAULT '',
            is_bot INTEGER NOT NULL DEFAULT 0,
            entered_at INTEGER NOT NULL,
            left_at INTEGER NOT NULL,
            js_verified INTEGER NOT NULL DEFAULT 0,
            scroll_pct INTEGER NOT NULL DEFAULT 0,
            os_name TEXT NOT NULL DEFAULT 'Unknown',
            device_type TEXT NOT NULL DEFAULT 'Desktop',
            utm_source TEXT NOT NULL DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_visits_entered ON visits(entered_at);
        CREATE INDEX IF NOT EXISTS idx_visits_path ON visits(path);
    ");
    return $pdo;
}

function stats_client_ip(): string
{
    return (string)($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
}

function stats_is_bot(string $ua): int
{
    if ($ua === '' || strlen($ua) < 15) {
        return 1;
    }
    if (empty($_SERVER['HTTP_ACCEPT_LANGUAGE']) || empty($_SERVER['HTTP_ACCEPT'])) {
        return 1;
    }
    // База сигнатур поисковых роботов, парсеров, AI-краулеров и скриптов
    $patterns = [
        'bot', 'crawl', 'spider', 'slurp', 'yandex', 'google', 'bing', 'yahoo', 'baidu', 'duckduck',
        'gptbot', 'chatgpt', 'claudebot', 'anthropic', 'bytespider', 'ccbot', 'perplexity',
        'ahrefs', 'semrush', 'mj12bot', 'dotbot', 'screaming frog', 'megaindex', 'serpstat',
        'curl', 'wget', 'python', 'requests', 'aiohttp', 'httpx', 'go-http-client', 'node-fetch', 'axios',
        'okhttp', 'java/', 'libwww', 'php/', 'guzzle', 'ruby', 'perl', 'postman', 'insomnia',
        'headless', 'phantomjs', 'selenium', 'puppeteer', 'playwright', 'webdriver', 'lighthouse', 'pagespeed',
        'telegrambot', 'whatsapp', 'viber', 'vkshare', 'facebookexternalhit', 'twitterbot', 'linkedinbot',
        'monitoring', 'uptime', 'statuscake', 'pingdom', 'zabbix', 'prometheus'
    ];
    return preg_match('/' . implode('|', $patterns) . '/i', $ua) ? 1 : 0;
}

function stats_parse_device(string $ua): array
{
    $os = 'Другая ОС';
    if (preg_match('/windows nt/i', $ua)) $os = 'Windows';
    elseif (preg_match('/android/i', $ua)) $os = 'Android';
    elseif (preg_match('/iphone|ipad|ipod/i', $ua)) $os = 'iOS';
    elseif (preg_match('/mac os x|macintosh/i', $ua)) $os = 'macOS';
    elseif (preg_match('/linux|ubuntu|debian|centos|fedora/i', $ua)) $os = 'Linux';

    $device = 'Desktop';
    if (preg_match('/ipad|tablet/i', $ua)) $device = 'Tablet';
    elseif (preg_match('/mobile|android|iphone|ipod/i', $ua)) $device = 'Mobile';

    return [$os, $device];
}

function stats_record(string $path, string $ref, string $utm): ?string
{
    $now   = time();
    $token = bin2hex(random_bytes(12));
    $ip    = stats_client_ip();
    $ua    = substr((string)($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 255);
    $bot   = stats_is_bot($ua);
    [$os, $device] = stats_parse_device($ua);

    $cleanPath = substr((string)parse_url($path, PHP_URL_PATH), 0, 255) ?: '/';
    $cleanRef  = substr($ref, 0, 255);
    $cleanUtm  = substr(preg_replace('/[^a-zA-Z0-9_\-\.]/', '', $utm), 0, 64);

    $stmt = stats_db()->prepare('
        INSERT INTO visits (token, ip, path, referrer, user_agent, is_bot, entered_at, left_at, js_verified, scroll_pct, os_name, device_type, utm_source)
        VALUES (:token, :ip, :path, :ref, :ua, :bot, :entered, :left, 0, 0, :os, :dev, :utm)
    ');
    $stmt->execute([
        ':token' => $token, ':ip' => $ip, ':path' => $cleanPath, ':ref' => $cleanRef,
        ':ua' => $ua, ':bot' => $bot, ':entered' => $now, ':left' => $now,
        ':os' => $os, ':dev' => $device, ':utm' => $cleanUtm,
    ]);
    return ($bot === 1) ? null : $token;
}

// 1. Прием JS-пингов активности (время на сайте, глубина скролла, подтверждение человека)
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && ($_GET['stats_ping'] ?? '') === '1') {
    $data = json_decode((string)file_get_contents('php://input'), true);
    if (is_array($data)) {
        $token = (string)($data['token'] ?? '');
        $scroll = max(0, min(100, (int)($data['scroll'] ?? 0)));
        $human = !empty($data['human']) ? 1 : 0;
        if (preg_match('/^[a-f0-9]{24}$/', $token)) {
            $stmt = stats_db()->prepare('UPDATE visits SET left_at = :now, scroll_pct = MAX(scroll_pct, :scroll), js_verified = CASE WHEN :human = 1 THEN 1 ELSE js_verified END WHERE token = :token AND ip = :ip');
            $stmt->execute([':now' => time(), ':scroll' => $scroll, ':human' => $human, ':token' => $token, ':ip' => stats_client_ip()]);
        }
    }
    http_response_code(204);
    exit;
}

// 2. Отдача JS-трекера по запросу (<script src="/track.php?js=1" defer></script>)
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'GET' && ($_GET['js'] ?? '') === '1') {
    header('Content-Type: application/javascript; charset=utf-8');
    header('Cache-Control: no-store');

    $pageUrl = (string)($_SERVER['HTTP_REFERER'] ?? '/');
    $extRef  = (string)($_GET['ref'] ?? '');
    $utm = '';
    parse_str((string)parse_url($pageUrl, PHP_URL_QUERY), $q);
    $utm = (string)($q['utm_source'] ?? '');

    $token = stats_record($pageUrl, $extRef, $utm);
    if ($token === null) {
        exit;
    }

    $u = json_encode('/track.php?stats_ping=1');
    $t = json_encode($token);
    echo "(()=>{const u={$u},t={$t};let s=0,h=0;const sc=()=>{const d=document.documentElement,p=Math.min(100,Math.round(((window.scrollY||d.scrollTop||0)/Math.max(d.scrollHeight-window.innerHeight,1))*100));if(p>s)s=p;};const p=()=>{sc();const b=JSON.stringify({token:t,scroll:s,human:h});navigator.sendBeacon?navigator.sendBeacon(u,new Blob([b],{type:'application/json'})):fetch(u,{method:'POST',body:b,keepalive:true}).catch(()=>{});};const m=()=>{if(!h){h=1;p();}};['mousemove','scroll','touchstart','keydown','click'].forEach(e=>window.addEventListener(e,m,{passive:true,once:true}));window.addEventListener('scroll',sc,{passive:true});setTimeout(p,2500);const iv=setInterval(p,12000);document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='hidden')p();});window.addEventListener('pagehide',()=>{clearInterval(iv);p();});})();";
    exit;
}