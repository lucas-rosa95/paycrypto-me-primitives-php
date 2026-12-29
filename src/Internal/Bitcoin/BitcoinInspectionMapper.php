<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Bitcoin;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Inspection\AssemblyInspectionView;
use PayCryptoMe\Primitives\Inspection\RouteInspectionView;
use PayCryptoMe\Primitives\Inspection\StepInspectionView;
use PayCryptoMe\Primitives\Internal\Core\AssemblyInspectionView as CoreAssemblyInspectionView;
use PayCryptoMe\Primitives\Internal\Core\RouteInspectionView as CoreRouteInspectionView;

/**
 * @internal
 */
final class BitcoinInspectionMapper
{
    private function __construct() {}

    public static function mapAssembly(CoreAssemblyInspectionView $core): AssemblyInspectionView
    {
        if ($core->preludeLabel === null) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }
        $routes = [];
        foreach ($core->routes as $rk => $coreRoute) {
            $routes[$rk] = self::mapRoute($coreRoute);
        }

        return new AssemblyInspectionView(
            protocolId: $core->protocolId,
            revisionId: $core->revisionId,
            maxSecurityTier: $core->maxSecurityTier,
            catalogueDigest: $core->catalogueDigest,
            preludeCapability: $core->preludeLabel,
            supportedRoutes: $core->supportedRoutes,
            providerBindings: $core->providerBindings,
            routes: $routes,
        );
    }

    public static function mapRoute(CoreRouteInspectionView $core): RouteInspectionView
    {
        $steps = [];
        foreach ($core->steps as $idx => $coreStep) {
            $steps[] = new StepInspectionView(
                index: $idx,
                occurrencePath: $coreStep->at,
                capability: $coreStep->capability,
                ownership: $coreStep->ownership,
                securityTier: $coreStep->securityTier,
                providerContracts: $coreStep->providerContracts,
                providerLabels: $coreStep->providerLabels,
                inputs: $coreStep->inputs,
                parameters: $coreStep->parameters,
                outputs: $coreStep->outputs,
            );
        }

        return new RouteInspectionView(
            routeKey: $core->routeKey,
            networkId: $core->networkId,
            policy: $core->policy,
            bodyContract: $core->bodyContract,
            rootFlow: $core->rootFlow,
            stepCount: $core->stepCount,
            steps: $steps,
            outputs: $core->outputs,
        );
    }
}
