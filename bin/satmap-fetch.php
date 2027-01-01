<?php
// Link Portal – henter banedata til Starlink-kartet (systemd: linkportal-satmap.timer, hver time, som linkportal).
// Selve hentingen skjer bare når dataene er rundt tre timer gamle, og tidligst seks timer etter en feil.
//   php bin/satmap-fetch.php [-v]
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require __DIR__ . '/../lib.php';
require __DIR__ . '/../satmap.php';
try { $r = sat_run(); if (in_array('-v', $argv, true)) echo $r, "\n"; }
catch (Throwable $e) { fwrite(STDERR, $e->getMessage() . "\n"); exit(1); }
