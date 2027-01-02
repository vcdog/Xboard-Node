<?php
declare(strict_types=1);

// Only the disposable HTTP fixture may use this helper.
if (getenv('XSE_REVIEWED_RECOVERY_CI') !== '1' ||
    getenv('APP_ENV') !== 'testing' ||
    getenv('DB_HOST') !== '127.0.0.1' ||
    getenv('DB_DATABASE') !== 'xse_http_ci' ||
    getenv('DB_USERNAME') !== 'xse_ci' ||
    getcwd() !== '/upstream-panel' ||
    count($argv) !== 4 ||
    !in_array($argv[1], ['rotate', 'audit'], true) ||
    !ctype_digit($argv[2]) || !ctype_digit($argv[3])) {
    exit(2);
}
require '/upstream-panel/vendor/autoload.php';
$app = require '/upstream-panel/bootstrap/app.php';
$app->make(\Illuminate\Contracts\Console\Kernel::class)->bootstrap();
if (config('database.connections.mysql.host') !== '127.0.0.1' ||
    DB::connection()->getDatabaseName() !== 'xse_http_ci' ||
    config('app.url') !== 'http://127.0.0.1:18088') {
    exit(3);
}
$scope = (int) $argv[2];
$node = (int) $argv[3];
$binding = DB::table('xse_native_nodes')->where('scope_id', $scope)->where('node_id', $node)->sole();
$server = DB::table('v2_server')->where('id', $node)->sole();
$user = DB::table('v2_user')->where('id', 14)->where('email', 'fixture14@example.invalid')->sole();
if (!$binding->billing_enabled || $server->name !== 'reviewed grant recovery CI') {
    exit(4);
}
if ($argv[1] === 'rotate') {
    // A quota-plan change changes the compatible billing period without
    // resetting native user traffic or stat rows.
    $rows = DB::table('v2_user')->where('id', 14)
        ->where('transfer_enable', $user->transfer_enable)
        ->update(['transfer_enable' => (int) $user->transfer_enable + 1]);
    if ($rows !== 1) {
        exit(5);
    }
    echo "{\"rotated\":true}\n";
    exit(0);
}
DB::statement('SET TRANSACTION READ ONLY');
DB::beginTransaction();
try {
    $u = DB::table('v2_user')->where('id', 14)->sole();
    $r = DB::table('xse_native_receipts')->where('scope_id', $scope)->where('node_id', $node)
        ->orderBy('id')->get(['report_id', 'digest', 'charged', 'payload']);
    $n = DB::table('v2_server')->where('id', $node)->sole();
    $us = DB::table('v2_stat_user')->where('user_id', 14);
    $ns = DB::table('v2_stat_server')->where('server_id', $node)->where('server_type', 'snell');
    $out = [
        'bytes' => [(int) $u->u, (int) $u->d],
        'node_bytes' => [(int) $n->u, (int) $n->d],
        'user_daily' => [(int) $us->sum('u'), (int) $us->sum('d')],
        'node_daily' => [(int) $ns->sum('u'), (int) $ns->sum('d')],
        'receipts' => [],
    ];
    $reviews = DB::table('xse_native_reconciliation')->where('scope_id', $scope)
        ->where('node_id', $node)->orderBy('id')->get();
    if ($reviews->isNotEmpty()) {
        $out['review_sha'] = hash('sha256', json_encode($reviews, JSON_THROW_ON_ERROR));
    }
    foreach ($r as $x) {
        if (!hash_equals($x->digest, hash('sha256', $x->payload))) {
            exit(6);
        }
        $lines = json_decode($x->payload, true, 512, JSON_THROW_ON_ERROR);
        if (count($lines) !== 1 || (int) $lines[0]['user_id'] !== 14) {
            exit(7);
        }
        $out['receipts'][] = ['id' => $x->report_id, 'digest' => $x->digest,
            'charged' => (bool) $x->charged, 'grant_sha' => hash('sha256', $lines[0]['grant_id']), 'bytes' => [(int) $lines[0]['upload'], (int) $lines[0]['download']]];
    }
    echo json_encode($out, JSON_THROW_ON_ERROR), PHP_EOL;
} finally {
    DB::rollBack();
}
