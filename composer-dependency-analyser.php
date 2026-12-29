<?php

declare(strict_types=1);

use ShipMonk\ComposerDependencyAnalyser\Config\Configuration;
use ShipMonk\ComposerDependencyAnalyser\Config\ErrorType;

return (new Configuration())
    ->disableComposerAutoloadPathScan()
    ->addPathToScan(__DIR__ . '/src', isDev: false)
    ->addPathToScan(__DIR__ . '/tests', isDev: true)
    // Issue #50: simplito/elliptic-php requires GMP via simplito/bn-php; src/ has no direct gmp_* call.
    ->ignoreErrorsOnExtension('ext-gmp', [ErrorType::UNUSED_DEPENDENCY]);
