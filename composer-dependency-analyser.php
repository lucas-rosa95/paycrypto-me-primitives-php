<?php

declare(strict_types=1);

use ShipMonk\ComposerDependencyAnalyser\Config\Configuration;

// SimplitoSecp256k1Adapter references \GMP::class directly so ext-gmp is detected in src/.
return (new Configuration())
    ->disableComposerAutoloadPathScan()
    ->addPathToScan(__DIR__ . '/src', isDev: false)
    ->addPathToScan(__DIR__ . '/tests', isDev: true);
