<?php
declare(strict_types=0);

namespace M05C6Lab;

use M05C3Lab\ImmutableNetworkDefinition as Network;
use M05C5Lab\AdmittedPlanRecord;
use M05C5Lab\AuditExecutionLog;
use M05C5Lab\AuditSourceCapture;
use M05C5Lab\CapabilityDouble;
use M05C5Lab\NetworkPairedSelection;
use M05C5Lab\PlanProvenance;
use M05C5Lab\ProviderWiring;
use M05C5Lab\QualificationCatalogue;

// Explicit weak-caller (declare(strict_types=0)) F3 replay helper — ZERO eval()!
// Returns invoker closures compiled in PHP weak-typing mode so every C6 externally callable surface
// is tested against genuine weak-mode caller coercion semantics.

$weakIntCallee = static fn (int $n): int => $n;
$weakStrCallee = static fn (string $s): string => $s;
$weakBoolCallee = static fn (bool $b): bool => $b;

return [
    // Weak-coercion canary proofs confirming declare(strict_types=0) is genuinely active in this file.
    'proveWeakInt' => static fn (mixed $v): int => $weakIntCallee($v),
    'proveWeakStr' => static fn (mixed $v): string => $weakStrCallee($v),
    'proveWeakBool' => static fn (mixed $v): bool => $weakBoolCallee($v),

    // Surface 1: ShippedAssemblyV6::derivePublic() & QualificationAssemblyV6::derivePublic() (all 4 args + secondary $log)
    'shippedDerivePublic' => static fn (
        ShippedAssemblyV6 $asm,
        mixed $extendedPublicKey,
        mixed $relativePath,
        mixed $network,
        mixed $policy,
        mixed $log = null,
    ): C6PublicAddressResult => $asm->derivePublic($extendedPublicKey, $relativePath, $network, $policy, $log),

    'qualDerivePublic' => static fn (
        QualificationAssemblyV6 $asm,
        mixed $extendedPublicKey,
        mixed $relativePath,
        mixed $network,
        mixed $policy,
        mixed $log = null,
    ): C6PublicAddressResult => $asm->derivePublic($extendedPublicKey, $relativePath, $network, $policy, $log),

    // Surface 2: Inspection & route-key lookups (inspectRoute, inspectRouteAsArray, provenanceForRoute, admittedPlanRecord, select, selectionForRoute)
    'shippedInspectRoute' => static fn (ShippedAssemblyV6 $asm, mixed $routeKey): RouteInspectionView =>
        $asm->inspectRoute($routeKey),
    'shippedInspectRouteAsArray' => static fn (ShippedAssemblyV6 $asm, mixed $routeKey): array =>
        $asm->inspectRouteAsArray($routeKey),
    'shippedProvenanceForRoute' => static fn (ShippedAssemblyV6 $asm, mixed $routeKey): PlanProvenance =>
        $asm->provenanceForRoute($routeKey),
    'shippedAdmittedPlanRecord' => static fn (ShippedAssemblyV6 $asm, mixed $routeKey): AdmittedPlanRecord =>
        $asm->admittedPlanRecord($routeKey),
    'shippedSelect' => static fn (ShippedAssemblyV6 $asm, mixed $network, mixed $policy): NetworkPairedSelection =>
        $asm->select($network, $policy),
    'shippedSelectionForRoute' => static fn (ShippedAssemblyV6 $asm, mixed $routeKey): NetworkPairedSelection =>
        $asm->selectionForRoute($routeKey),

    'qualInspectRoute' => static fn (QualificationAssemblyV6 $asm, mixed $routeKey): RouteInspectionView =>
        $asm->inspectRoute($routeKey),
    'qualInspectRouteAsArray' => static fn (QualificationAssemblyV6 $asm, mixed $routeKey): array =>
        $asm->inspectRouteAsArray($routeKey),
    'qualProvenanceForRoute' => static fn (QualificationAssemblyV6 $asm, mixed $routeKey): PlanProvenance =>
        $asm->provenanceForRoute($routeKey),
    'qualAdmittedPlanRecord' => static fn (QualificationAssemblyV6 $asm, mixed $routeKey): AdmittedPlanRecord =>
        $asm->admittedPlanRecord($routeKey),

    // Surface 3: Assembly factories ($executionMode — agreed default '1A')
    'buildShipped' => static fn (
        ProviderWiring $wiring,
        mixed $executionMode = '1A',
        ?AssemblyLimits $limits = null,
    ): ShippedAssemblyV6 => ShippedAssemblyV6::buildShipped($wiring, $executionMode, $limits),

    'buildM06P2pkh' => static fn (
        ProviderWiring $wiring,
        mixed $executionMode = '1A',
        ?AssemblyLimits $limits = null,
    ): ShippedAssemblyV6 => ShippedAssemblyV6::buildM06P2pkh($wiring, $executionMode, $limits),

    /** @param list<CapabilityDouble> $doubles */
    'buildQualification' => static fn (
        QualificationCatalogue $catalogue,
        ProviderWiring $wiring,
        array $doubles = [],
        mixed $executionMode = '1A',
        ?AssemblyLimits $limits = null,
        ?AuditSourceCapture $capture = null,
    ): QualificationAssemblyV6 => QualificationAssemblyV6::build(
        $catalogue,
        $wiring,
        $doubles,
        $executionMode,
        $limits,
        $capture,
    ),

    // Surface 4: C6PointAdditionOutcome::finite()
    'pointOutcomeFinite' => static fn (mixed $compressedPublicKey): C6PointAdditionOutcome =>
        C6PointAdditionOutcome::finite($compressedPublicKey),

    // Surface 5: AssemblyLimits::fromValues() (all 5 limit arguments)
    'assemblyLimitsFromValues' => static fn (
        mixed $maxFlows,
        mixed $maxStepsPerFlow,
        mixed $maxExpandedNodesPerRoute,
        mixed $maxTotalExpandedNodes,
        mixed $maxOccurrenceDepth,
    ): AssemblyLimits => AssemblyLimits::fromValues(
        $maxFlows,
        $maxStepsPerFlow,
        $maxExpandedNodesPerRoute,
        $maxTotalExpandedNodes,
        $maxOccurrenceDepth,
    ),

    // Surface 6 (NB2): Hardened secondary/helper C6 surfaces
    'qualExecuteSyntheticRoute' => static fn (
        QualificationAssemblyV6 $asm,
        mixed $network,
        mixed $policy,
        mixed $address,
        mixed $log = null,
    ): array => $asm->executeSyntheticRoute($network, $policy, $address, $log),

    'zeroNodeDispatch' => static fn (
        mixed $executionMode,
        BoundRoutePlan $plan,
        array $rootInputs,
        array $rootParams,
        ProviderWiring $wiring,
        ?AuditExecutionLog $log = null,
    ): array => ZeroNodeDispatchGate::dispatch($executionMode, $plan, $rootInputs, $rootParams, $wiring, $log),

    'boundRoutePlanFromVerified' => static fn (
        string $routeKey,
        Network $network,
        string $policy,
        array $nodes,
        array $outputs,
        PlanProvenance $provenance,
        mixed $executionMode = '1A',
        bool $zeroNodeOptIn = false,
    ): BoundRoutePlan => BoundRoutePlan::fromVerifiedComponents(
        $routeKey,
        $network,
        $policy,
        $nodes,
        $outputs,
        $provenance,
        $executionMode,
        $zeroNodeOptIn,
    ),

    'newPublicAddressResult' => static fn (
        mixed $address,
        mixed $network,
        mixed $policy,
        mixed $relativePath,
    ): C6PublicAddressResult => new C6PublicAddressResult($address, $network, $policy, $relativePath),

    'newAdmittedPublicRequest' => static fn (
        mixed $networkId,
        mixed $policy,
        mixed $extendedPublicKey,
        mixed $relativePath,
    ): C6AdmittedPublicRequest => new C6AdmittedPublicRequest($networkId, $policy, $extendedPublicKey, $relativePath),
];
