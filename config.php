<?php
// Konfigurasjon for Link Portal.
return [
    // Mappe for lenker, innstillinger, backup og sessions. Skal ligge UTENFOR webroot,
    // i en mappe bare PHP-FPM-brukeren kan skrive til.
    // Kan overstyres med miljøvariabelen LINKPORTAL_DATA (f.eks. ved lokal testing).
    'data_dir' => getenv('LINKPORTAL_DATA') ?: '/var/lib/linkportal',
];
