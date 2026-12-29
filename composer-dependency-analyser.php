<?php

declare(strict_types=1);

use ShipMonk\ComposerDependencyAnalyser\Config\Configuration;
use ShipMonk\ComposerDependencyAnalyser\Config\ErrorType;

return (new Configuration())
    ->disableComposerAutoloadPathScan()
    ->addPathToScan(__DIR__ . '/src', isDev: false)
    ->addPathToScan(__DIR__ . '/tests', isDev: true)
    // Issue #50: simplito/elliptic-php requires GMP via simplito/bn-php; src/ has no direct gmp_* call,
    // while tests/Support/GmpBase58CheckAdapter uses gmp_* directly.
    ->ignoreErrorsOnExtension('ext-gmp', [ErrorType::PROD_DEPENDENCY_ONLY_IN_DEV]);
