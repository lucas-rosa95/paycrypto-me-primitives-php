<?php
declare(strict_types=0);

namespace PayCryptoMe\FitnessLab;

use PayCryptoMe\FitnessLab\CandidateA\AssemblyLimits;
use PayCryptoMe\FitnessLab\CandidateA\GenericProviderWiring;
use PayCryptoMe\FitnessLab\CandidateA\NetworkSchema;
use PayCryptoMe\FitnessLab\CandidateA\ProtocolAssembly;
use PayCryptoMe\FitnessLab\CandidateA\ProtocolNetworkDefinition;
use PayCryptoMe\FitnessLab\CandidateA\RouteInspectionView;
use PayCryptoMe\FitnessLab\CandidateB\BitcoinPublicAddressAssembly;
use PayCryptoMe\FitnessLab\CandidateB\BitcoinRouteInspectionView;
use PayCryptoMe\FitnessLab\Packs\BitcoinPublicAddressResult;

// Explicit weak-caller (declare(strict_types=0)) F3 replay helper — ZERO eval()!

$weakIntCallee = static fn (int $n): int => $n;
$weakStrCallee = static fn (string $s): string => $s;
$weakBoolCallee = static fn (bool $b): bool => $b;

return [
    // Canary proofs confirming declare(strict_types=0) is active in this file.
    'proveWeakInt' => static fn (mixed $v): int => $weakIntCallee($v),
    'proveWeakStr' => static fn (mixed $v): string => $weakStrCallee($v),
    'proveWeakBool' => static fn (mixed $v): bool => $weakBoolCallee($v),

    // Candidate A public surfaces
    'candidateAExecute' => static fn (
        ProtocolAssembly $asm,
        mixed $network,
        mixed $policy,
        mixed $request,
    ): mixed => $asm->execute($network, $policy, $request),

    'candidateAInspectRoute' => static fn (ProtocolAssembly $asm, mixed $routeKey): RouteInspectionView =>
        $asm->inspectRoute($routeKey),

    'candidateAWiringGet' => static fn (GenericProviderWiring $wiring, mixed $contract): object =>
        $wiring->get($contract),

    'candidateALimitsFromValues' => static fn (
        mixed $maxFlows,
        mixed $maxSteps,
        mixed $maxPerRoute,
        mixed $maxTotal,
        mixed $maxDepth,
    ): AssemblyLimits => AssemblyLimits::fromValues($maxFlows, $maxSteps, $maxPerRoute, $maxTotal, $maxDepth),

    'candidateANetworkFromSchema' => static fn (
        NetworkSchema $schema,
        mixed $identifier,
        mixed $parameters,
        mixed $policyMeta = [],
    ): ProtocolNetworkDefinition => ProtocolNetworkDefinition::fromSchema($schema, $identifier, $parameters, $policyMeta),

    // Candidate B public surfaces
    'candidateBDerivePublic' => static fn (
        BitcoinPublicAddressAssembly $asm,
        mixed $extendedPublicKey,
        mixed $relativePath,
        mixed $network,
        mixed $policy,
    ): BitcoinPublicAddressResult => $asm->derivePublic($extendedPublicKey, $relativePath, $network, $policy),

    'candidateBInspectRoute' => static fn (BitcoinPublicAddressAssembly $asm, mixed $routeKey): BitcoinRouteInspectionView =>
        $asm->inspectRoute($routeKey),
];
