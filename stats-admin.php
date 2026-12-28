<?php
declare(strict_types=1);

require_once __DIR__ . '/track.php';

$authFile = STATS_DB_DIR . '/secret_auth.php';
$authCfg = is_file($authFile) ? require $authFile : ['login' => '', 'pass_hash' => ''];

const RATE_LIMIT_FILE = STATS_DB_DIR . '/login_limits.json';

ini_set('session.use_strict_mode', '1');
session_set_cookie_params([
    'httponly' => true,
    'secure'   => (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off'),
    'samesite' => 'Strict',
]);
session_start();

header('X-Robots-Tag: noindex, nofollow');
header('Cache-Control: no-store');

function load_limits(): array
{
    if (!is_file(RATE_LIMIT_FILE)) {
        return [];
    }
    $data = json_decode((string)file_get_contents(RATE_LIMIT_FILE), true);
    return is_array($data) ? $data : [];
}

function save_limits(array $limits): void
{
    file_put_contents(RATE_LIMIT_FILE, json_encode($limits), LOCK_EX);
}

$ip = stats_client_ip();
$now = time();

if (isset($_GET['logout'])) {
    session_destroy();
    header('Location: ' . strtok((string)$_SERVER['REQUEST_URI'], '?'));
    exit;
}

if (empty($_SESSION['csrf'])) {
    $_SESSION['csrf'] = bin2hex(random_bytes(16));
}

$error = '';
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && isset($_POST['login'], $_POST['password'])) {
    $limits = load_limits();
    $entry = $limits[$ip] ?? ['fails' => 0, 'until' => 0];

    if ($entry['until'] > $now) {
        $error = 'Слишком много попыток. Подожди 15 минут.';
    } elseif (!hash_equals($_SESSION['csrf'], (string)($_POST['csrf'] ?? ''))) {
        $error = 'Сессия формы устарела, обнови страницу.';
    } elseif (empty($authCfg['login']) || empty($authCfg['pass_hash'])) {
        $error = 'Файл секретов не найден на сервере.';
    } else {
        $loginOk = hash_equals((string)$authCfg['login'], (string)$_POST['login']);
        $passOk  = password_verify((string)$_POST['password'], (string)$authCfg['pass_hash']);
        if ($loginOk && $passOk) {
            unset($limits[$ip]);
            save_limits($limits);
            session_regenerate_id(true);
            $_SESSION['stats_auth'] = true;
            header('Location: ' . strtok((string)$_SERVER['REQUEST_URI'], '?'));
            exit;
        }
        usleep(600000);
        $entry['fails']++;
        if ($entry['fails'] >= 5) {
            $entry['until'] = $now + 900;
            $entry['fails'] = 0;
        }
        $limits[$ip] = $entry;
        save_limits($limits);
        $error = 'Неверный логин или пароль.';
    }
}

if (empty($_SESSION['stats_auth'])):
?>
<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <meta name="robots" content="noindex,nofollow">
  <title>Вход в статистику</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; display: grid; place-items: center; min-height: 100vh; margin: 0; }
    form { background: #1e293b; padding: 28px; border-radius: 12px; width: 320px; display: grid; gap: 12px; }
    input, button { padding: 10px 12px; border-radius: 8px; border: 1px solid #334155; font-size: 15px; }
    input { background: #0f172a; color: #f8fafc; }
    button { background: #2563eb; color: #fff; border: none; cursor: pointer; font-weight: 600; }
    .err { color: #f87171; font-size: 14px; }
  </style>
</head>
<body>
  <form method="post" autocomplete="off">
    <h2 style="margin:0 0 4px">Аналитика</h2>
    <?php if ($error !== ''): ?><div class="err"><?= htmlspecialchars($error, ENT_QUOTES) ?></div><?php endif; ?>
    <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf'], ENT_QUOTES) ?>">
    <input type="text" name="login" placeholder="Логин" required>
    <input type="password" name="password" placeholder="Пароль" required>
    <button type="submit">Войти</button>
  </form>
</body>
</html>
<?php
exit;
endif;

$days = max(1, min(90, (int)($_GET['days'] ?? 14)));
$mode = $_GET['mode'] ?? 'humans';
$since = strtotime("-{$days} days midnight");

if ($mode === 'all') {
    $filterSql = '';
} elseif ($mode === 'clean') {
    $filterSql = 'AND is_bot = 0';
} else {
    $mode = 'humans';
    $filterSql = 'AND is_bot = 0 AND js_verified = 1';
}

$db = stats_db();

$dailyStmt = $db->prepare("
    SELECT strftime('%Y-%m-%d', entered_at, 'unixepoch', 'localtime') AS day,
           COUNT(*) AS hits,
           COUNT(DISTINCT ip) AS uniq_ips
    FROM visits
    WHERE entered_at >= :since {$filterSql}
    GROUP BY day
    ORDER BY day ASC
");
$dailyStmt->execute([':since' => $since]);
$dailyRows = [];
foreach ($dailyStmt->fetchAll() as $row) {
    $dailyRows[$row['day']] = $row;
}

$series = [];
$maxHits = 1;
for ($i = $days - 1; $i >= 0; $i--) {
    $d = date('Y-m-d', strtotime("-{$i} days"));
    $hits = (int)($dailyRows[$d]['hits'] ?? 0);
    $uniq = (int)($dailyRows[$d]['uniq_ips'] ?? 0);
    $maxHits = max($maxHits, $hits);
    $series[] = ['day' => $d, 'hits' => $hits, 'uniq' => $uniq];
}

$pagesStmt = $db->prepare("
    SELECT path, COUNT(*) AS hits, COUNT(DISTINCT ip) AS uniq_ips,
           ROUND(AVG(MAX(0, left_at - entered_at))) AS avg_sec,
           ROUND(AVG(scroll_pct)) AS avg_scroll
    FROM visits
    WHERE entered_at >= :since {$filterSql}
    GROUP BY path
    ORDER BY hits DESC
    LIMIT 20
");
$pagesStmt->execute([':since' => $since]);
$pages = $pagesStmt->fetchAll();

$osStmt = $db->prepare("
    SELECT os_name, device_type, COUNT(*) AS cnt
    FROM visits
    WHERE entered_at >= :since {$filterSql}
    GROUP BY os_name, device_type
    ORDER BY cnt DESC
    LIMIT 10
");
$osStmt->execute([':since' => $since]);
$osStats = $osStmt->fetchAll();

$utmStmt = $db->prepare("
    SELECT CASE WHEN utm_source != '' THEN ('UTM: ' || utm_source) ELSE referrer END AS src,
           COUNT(*) AS cnt,
           COUNT(DISTINCT ip) AS uniq_ips
    FROM visits
    WHERE entered_at >= :since {$filterSql} AND (utm_source != '' OR referrer != '')
    GROUP BY src
    ORDER BY cnt DESC
    LIMIT 10
");
$utmStmt->execute([':since' => $since]);
$utmStats = $utmStmt->fetchAll();

$perPage = 100;
$page = max(1, (int)($_GET['p'] ?? 1));

$countStmt = $db->prepare("SELECT COUNT(*) FROM visits WHERE entered_at >= :since {$filterSql}");
$countStmt->execute([':since' => $since]);
$totalVisits = (int)$countStmt->fetchColumn();
$totalPages = max(1, (int)ceil($totalVisits / $perPage));
$page = min($page, $totalPages);
$offset = ($page - 1) * $perPage;

$recentStmt = $db->prepare("
    SELECT ip, path, entered_at, left_at, is_bot, js_verified, scroll_pct, os_name, device_type, utm_source, referrer
    FROM visits
    WHERE entered_at >= :since {$filterSql}
    ORDER BY entered_at DESC
    LIMIT :limit OFFSET :offset
");
$recentStmt->bindValue(':since', $since, PDO::PARAM_INT);
$recentStmt->bindValue(':limit', $perPage, PDO::PARAM_INT);
$recentStmt->bindValue(':offset', $offset, PDO::PARAM_INT);
$recentStmt->execute();
$recent = $recentStmt->fetchAll();
?>
<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <meta name="robots" content="noindex,nofollow">
  <title>Аналитика сайта</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }
    .top { display: flex; gap: 12px; align-items: center; flex-wrap: wrap; margin-bottom: 20px; }
    a { color: #93c5fd; text-decoration: none; padding: 4px 8px; border-radius: 6px; }
    a.active { background: #2563eb; color: #fff; font-weight: 600; }
    .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }
    @media (max-width: 820px) { .grid-2 { grid-template-columns: 1fr; } }
    .card { background: #1e293b; border-radius: 12px; padding: 18px; margin-bottom: 20px; overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #334155; }
    th { color: #94a3b8; font-weight: 600; }
    .badge { display: inline-block; padding: 2px 6px; border-radius: 4px; font-size: 11px; font-weight: 600; }
    .b-human { background: #065f46; color: #6ee7b7; }
    .b-nojs { background: #78350f; color: #fcd34d; }
    .b-bot { background: #7f1d1d; color: #fca5a5; }
  </style>
</head>
<body>
  <div class="top">
    <h1 style="margin:0;margin-right:auto;font-size:20px;">Аналитика (<?= $totalVisits ?>)</h1>
    <a class="<?= $days === 7 ? 'active' : '' ?>" href="?days=7&mode=<?= $mode ?>">7 дн.</a>
    <a class="<?= $days === 14 ? 'active' : '' ?>" href="?days=14&mode=<?= $mode ?>">14 дн.</a>
    <a class="<?= $days === 30 ? 'active' : '' ?>" href="?days=30&mode=<?= $mode ?>">30 дн.</a>
    <span style="color:#475569">|</span>
    <a class="<?= $mode === 'humans' ? 'active' : '' ?>" href="?days=<?= $days ?>&mode=humans">Живые люди (JS)</a>
    <a class="<?= $mode === 'clean' ? 'active' : '' ?>" href="?days=<?= $days ?>&mode=clean">Без явных ботов</a>
    <a class="<?= $mode === 'all' ? 'active' : '' ?>" href="?days=<?= $days ?>&mode=all">Все (с ботами)</a>
    <a href="?logout=1" style="color:#f87171;">Выйти</a>
  </div>

  <div class="card">
    <h2 style="margin-top:0;font-size:16px;">Просмотры по дням (макс. <?= $maxHits ?>)</h2>
    <svg viewBox="0 0 <?= count($series) * 44 ?> 180" width="100%" height="180" role="img">
      <?php foreach ($series as $idx => $pt):
          $h = (int)round(($pt['hits'] / $maxHits) * 120);
          $x = $idx * 44 + 8;
          $y = 140 - $h;
      ?>
        <rect x="<?= $x ?>" y="<?= $y ?>" width="28" height="<?= max(2, $h) ?>" rx="4" fill="#3b82f6"/>
        <text x="<?= $x + 14 ?>" y="<?= $y - 5 ?>" fill="#cbd5e1" font-size="10" text-anchor="middle"><?= $pt['hits'] ?></text>
        <text x="<?= $x + 14 ?>" y="160" fill="#94a3b8" font-size="9" text-anchor="middle"><?= substr($pt['day'], 5) ?></text>
      <?php endforeach; ?>
    </svg>
  </div>

  <div class="grid-2">
    <div class="card">
      <h2 style="margin-top:0;font-size:16px;">Системы и устройства</h2>
      <table>
        <tr><th>ОС</th><th>Устройство</th><th>Визиты</th></tr>
        <?php foreach ($osStats as $o): ?>
          <tr>
            <td><?= htmlspecialchars($o['os_name'], ENT_QUOTES) ?></td>
            <td><?= htmlspecialchars($o['device_type'], ENT_QUOTES) ?></td>
            <td><?= (int)$o['cnt'] ?></td>
          </tr>
        <?php endforeach; ?>
      </table>
    </div>

    <div class="card">
      <h2 style="margin-top:0;font-size:16px;">Откуда пришли (Referrer / UTM)</h2>
      <table>
        <tr><th>Источник</th><th>Визиты</th><th>Уник. IP</th></tr>
        <?php foreach ($utmStats as $u): ?>
          <tr>
            <td><?= htmlspecialchars($u['src'], ENT_QUOTES) ?></td>
            <td><?= (int)$u['cnt'] ?></td>
            <td><?= (int)$u['uniq_ips'] ?></td>
          </tr>
        <?php endforeach; ?>
      </table>
    </div>
  </div>

  <div class="card">
    <h2 style="margin-top:0;font-size:16px;">Популярные страницы</h2>
    <table>
      <tr><th>Страница</th><th>Просмотры</th><th>Уник. IP</th><th>Ср. время</th><th>Скролл</th></tr>
      <?php foreach ($pages as $p): ?>
        <tr>
          <td><?= htmlspecialchars($p['path'], ENT_QUOTES) ?></td>
          <td><?= (int)$p['hits'] ?></td>
          <td><?= (int)$p['uniq_ips'] ?></td>
          <td><?= (int)$p['avg_sec'] ?> сек</td>
          <td><?= (int)$p['avg_scroll'] ?>%</td>
        </tr>
      <?php endforeach; ?>
    </table>
  </div>

  <div class="card">
    <h2 style="margin-top:0;font-size:16px;">Последние 100 визитов</h2>
    <table>
      <tr><th>Статус</th><th>IP</th><th>Страница</th><th>ОС</th><th>Время</th><th>Скролл</th><th>Откуда / UTM</th></tr>
      <?php foreach ($recent as $r):
          $dur = max(0, (int)$r['left_at'] - (int)$r['entered_at']);
          if ((int)$r['is_bot'] === 1) {
              $badge = '<span class="badge b-bot">Бот</span>';
          } elseif ((int)$r['js_verified'] === 1) {
              $badge = '<span class="badge b-human">Человек</span>';
          } else {
              $badge = '<span class="badge b-nojs">Без JS</span>';
          }
          $src = $r['utm_source'] !== '' ? ('UTM: ' . $r['utm_source']) : $r['referrer'];
      ?>
        <tr>
          <td><?= $badge ?></td>
          <td><?= htmlspecialchars($r['ip'], ENT_QUOTES) ?></td>
          <td><?= htmlspecialchars($r['path'], ENT_QUOTES) ?></td>
          <td><?= htmlspecialchars($r['os_name'], ENT_QUOTES) ?></td>
          <td><?= date('d.m H:i', (int)$r['entered_at']) ?> (<?= $dur ?>с)</td>
          <td><?= (int)$r['scroll_pct'] ?>%</td>
          <td><?= htmlspecialchars($src, ENT_QUOTES) ?></td>
        </tr>
      <?php endforeach; ?>
    </table>
    <?php if ($totalPages > 1):
        $baseQuery = 'days=' . $days . '&mode=' . $mode;
    ?>
      <div style="display:flex;gap:12px;align-items:center;margin-top:12px;font-size:14px;">
        <?php if ($page > 1): ?><a href="?<?= $baseQuery ?>&p=<?= $page - 1 ?>">← Новее</a><?php endif; ?>
        <span>Страница <?= $page ?> из <?= $totalPages ?> (всего <?= $totalVisits ?>)</span>
        <?php if ($page < $totalPages): ?><a href="?<?= $baseQuery ?>&p=<?= $page + 1 ?>">Старее →</a><?php endif; ?>
      </div>
    <?php endif; ?>
  </div>
</body>
</html>