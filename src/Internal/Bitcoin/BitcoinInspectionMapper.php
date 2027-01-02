<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Bitcoin;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Inspection\AssemblyInspectionView;
use PayCryptoMe\Primitives\Inspection\PortOrigin;
use PayCryptoMe\Primitives\Inspection\PortOriginKind;
use PayCryptoMe\Primitives\Inspection\RouteInspectionView;
use PayCryptoMe\Primitives\Inspection\SecurityTier;
use PayCryptoMe\Primitives\Inspection\StepInspectionView;
use PayCryptoMe\Primitives\Inspection\StepOwnership;
use PayCryptoMe\Primitives\Internal\Core\AssemblyInspectionView as CoreAssemblyInspectionView;
use PayCryptoMe\Primitives\Internal\Core\CapabilityOwnership;
use PayCryptoMe\Primitives\Internal\Core\RouteInspectionView as CoreRouteInspectionView;

/**
 * @internal
 */
final class BitcoinInspectionMapper
{
    private const int MAX_ORIGIN_DEPTH = 32;

    private function __construct() {}

    public static function mapAssembly(CoreAssemblyInspectionView $core): AssemblyInspectionView
    {
        if ($core->preludeLabel === null) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }
        $maxSecurityTier = SecurityTier::tryFrom($core->maxSecurityTier);
        if ($maxSecurityTier === null) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }

        $routes = [];
        foreach ($core->routes as $rk => $coreRoute) {
            $routes[$rk] = self::mapRoute($coreRoute);
        }

        return new AssemblyInspectionView(
            protocolId: $core->protocolId,
            revisionId: $core->revisionId,
            maxSecurityTier: $maxSecurityTier,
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
            $ownership = match ($coreStep->ownership) {
                CapabilityOwnership::OWNED => StepOwnership::OWNED,
                CapabilityOwnership::DELEGATED => StepOwnership::DELEGATED,
            };
            $securityTier = SecurityTier::tryFrom($coreStep->securityTier);
            if ($securityTier === null) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }

            $steps[] = new StepInspectionView(
                index: $idx,
                occurrencePath: $coreStep->at,
                capability: $coreStep->capability,
                ownership: $ownership,
                securityTier: $securityTier,
                providerContracts: $coreStep->providerContracts,
                providerLabels: $coreStep->providerLabels,
                inputs: self::mapOriginMap($coreStep->inputs),
                parameters: self::mapOriginMap($coreStep->parameters),
                outputs: $coreStep->outputs,
            );
        }

        if ($core->stepCount !== count($steps)) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }

        return new RouteInspectionView(
            routeKey: $core->routeKey,
            networkId: $core->networkId,
            policy: $core->policy,
            bodyContract: $core->bodyContract,
            rootFlow: $core->rootFlow,
            steps: $steps,
            outputs: self::mapOriginMap($core->outputs),
        );
    }

    /**
     * @param array<string, mixed> $rawMap
     * @return array<string, PortOrigin>
     */
    private static function mapOriginMap(array $rawMap): array
    {
        $mapped = [];
        foreach ($rawMap as $port => $rawOrigin) {
            $mapped[$port] = self::mapOrigin($rawOrigin, 0);
        }

        return $mapped;
    }

    private static function mapOrigin(mixed $raw, int $depth): PortOrigin
    {
        if ($depth > self::MAX_ORIGIN_DEPTH || !is_array($raw) || !isset($raw['kind']) || !is_string($raw['kind'])) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }

        $kind = PortOriginKind::tryFrom($raw['kind']);
        if ($kind === null) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }

        return match ($kind) {
            PortOriginKind::INPUT => self::mapInputOrigin($raw),
            PortOriginKind::PARAMETER => self::mapParameterOrigin($raw),
            PortOriginKind::STEP_OUTPUT => self::mapStepOutputOrigin($raw),
            PortOriginKind::FIELD_PROJECTION => self::mapFieldProjectionOrigin($raw, $depth),
        };
    }

    /** @param array<mixed> $raw */
    private static function mapInputOrigin(array $raw): PortOrigin
    {
        if (count($raw) !== 2 || !isset($raw['port']) || !is_string($raw['port'])) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }

        return PortOrigin::input($raw['port']);
    }

    /** @param array<mixed> $raw */
    private static function mapParameterOrigin(array $raw): PortOrigin
    {
        if (count($raw) !== 2 || !isset($raw['port']) || !is_string($raw['port'])) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }

        return PortOrigin::parameter($raw['port']);
    }

    /** @param array<mixed> $raw */
    private static function mapStepOutputOrigin(array $raw): PortOrigin
    {
        if (
            count($raw) !== 3
            || !isset($raw['at'], $raw['port'])
            || !is_array($raw['at'])
            || !array_is_list($raw['at'])
            || !is_string($raw['port'])
        ) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }

        $occurrencePath = [];
        foreach ($raw['at'] as $segment) {
            if (!is_string($segment)) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
            $occurrencePath[] = $segment;
        }

        return PortOrigin::stepOutput($occurrencePath, $raw['port']);
    }

    /** @param array<mixed> $raw */
    private static function mapFieldProjectionOrigin(array $raw, int $depth): PortOrigin
    {
        if (count($raw) !== 3 || !isset($raw['from'], $raw['field']) || !is_string($raw['field'])) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }

        return PortOrigin::fieldProjection(self::mapOrigin($raw['from'], $depth + 1), $raw['field']);
    }
}
