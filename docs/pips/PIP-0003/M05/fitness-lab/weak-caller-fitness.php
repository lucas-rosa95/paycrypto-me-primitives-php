<?php
declare(strict_types=0);

namespace PayCryptoMe\FitnessLab;

use PayCryptoMe\FitnessLab\CandidateA\AssemblyInspectionView;
use PayCryptoMe\FitnessLab\CandidateA\AssemblyLimits;
use PayCryptoMe\FitnessLab\CandidateA\BoundRoute;
use PayCryptoMe\FitnessLab\CandidateA\GenericProviderWiring;
use PayCryptoMe\FitnessLab\CandidateA\NetworkSchema;
use PayCryptoMe\FitnessLab\CandidateA\ProtocolAssembly;
use PayCryptoMe\FitnessLab\CandidateA\ProtocolNetworkDefinition;
use PayCryptoMe\FitnessLab\CandidateA\RouteInspectionView;
use PayCryptoMe\FitnessLab\CandidateA\RouteRuntimeContext;
use PayCryptoMe\FitnessLab\CandidateA\RouteSpec;
use PayCryptoMe\FitnessLab\CandidateA\StepInspectionView;
use PayCryptoMe\FitnessLab\CandidateA\VerifiedFlowCatalogue;
use function PayCryptoMe\FitnessLab\CandidateA\detachDataDeep;
use PayCryptoMe\FitnessLab\CandidateB\BitcoinAssemblyInspectionView;
use PayCryptoMe\FitnessLab\CandidateB\BitcoinPublicAddressAssembly;
use PayCryptoMe\FitnessLab\CandidateB\BitcoinRouteInspectionView;
use PayCryptoMe\FitnessLab\CandidateB\BitcoinStepInspectionView;
use PayCryptoMe\FitnessLab\Packs\BitcoinAdmittedRequest;
use PayCryptoMe\FitnessLab\Packs\BitcoinPackOps;
use PayCryptoMe\FitnessLab\Packs\BitcoinPublicAddressResult;
use PayCryptoMe\FitnessLab\Packs\PackValidators;
use function PayCryptoMe\FitnessLab\Packs\defaultBitcoinM07Wiring;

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
        #[\SensitiveParameter] mixed $request,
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
        #[\SensitiveParameter] mixed $parameters,
        #[\SensitiveParameter] mixed $policyMeta = [],
    ): ProtocolNetworkDefinition => ProtocolNetworkDefinition::fromSchema($schema, $identifier, $parameters, $policyMeta),

    // Hardening surfaces: targets, budget by-ref, detach DTOs & data helpers
    'candidateARouteSpec' => static fn (
        mixed $networkId,
        mixed $policy,
        mixed $rootFlow,
        mixed $bodyContract,
        #[\SensitiveParameter] mixed $targets,
    ): RouteSpec => new RouteSpec($networkId, $policy, $rootFlow, $bodyContract, $targets),

    'candidateABoundRouteBudget' => static function (
        VerifiedFlowCatalogue $catalogue,
        RouteSpec $spec,
        GenericProviderWiring $wiring,
        int &$budget,
        ?AssemblyLimits $limits = null,
    ): BoundRoute {
        $eff = $limits ?? AssemblyLimits::defaultLimits();
        return BoundRoute::fromVerifiedCatalogue($catalogue, $spec, $wiring, $eff, $budget);
    },

    'candidateADetachDataDeep' => static fn (#[\SensitiveParameter] mixed $value): mixed => detachDataDeep($value),

    'candidateAStepView' => static fn (
        #[\SensitiveParameter] array $at,
        #[\SensitiveParameter] array $inputs,
        #[\SensitiveParameter] array $parameters,
        #[\SensitiveParameter] array $outputs,
    ): StepInspectionView => new StepInspectionView(
        $at,
        'cap',
        'owned',
        'PUBLIC_ONLY',
        false,
        [],
        [],
        $inputs,
        $parameters,
        $outputs,
    ),

    'candidateARouteView' => static fn (#[\SensitiveParameter] array $outputs): RouteInspectionView =>
        new RouteInspectionView('mainnet/p2pkh', 'mainnet', 'p2pkh', 'public-address', 'public-address', 0, [], $outputs),

    'candidateAAssemblyView' => static fn (#[\SensitiveParameter] array $supportedRoutes): AssemblyInspectionView =>
        new AssemblyInspectionView('p', 'r', 'PUBLIC_ONLY', 'd', null, $supportedRoutes, [], []),

    'candidateARouteContextMeta' => static fn (ProtocolNetworkDefinition $net, #[\SensitiveParameter] array $meta): RouteRuntimeContext =>
        new RouteRuntimeContext($net, 'p2pkh', [$net->identifier => $net], $meta),

    // Candidate B public surfaces
    'candidateBDerivePublic' => static fn (
        BitcoinPublicAddressAssembly $asm,
        #[\SensitiveParameter] mixed $extendedPublicKey,
        #[\SensitiveParameter] mixed $relativePath,
        mixed $network,
        mixed $policy,
    ): BitcoinPublicAddressResult => $asm->derivePublic($extendedPublicKey, $relativePath, $network, $policy),

    'candidateBInspectRoute' => static fn (BitcoinPublicAddressAssembly $asm, mixed $routeKey): BitcoinRouteInspectionView =>
        $asm->inspectRoute($routeKey),

    // Candidate B & Pack DTO / validator hardening surfaces
    'candidateBStepView' => static fn (#[\SensitiveParameter] array $at): BitcoinStepInspectionView =>
        new BitcoinStepInspectionView($at, 'cap', 'owned', []),

    'candidateBRouteView' => static fn (#[\SensitiveParameter] array $steps): BitcoinRouteInspectionView =>
        new BitcoinRouteInspectionView('mainnet/p2pkh', 'mainnet', 'p2pkh', count($steps), $steps),

    'candidateBAssemblyView' => static fn (#[\SensitiveParameter] array $supportedRoutes): BitcoinAssemblyInspectionView =>
        new BitcoinAssemblyInspectionView('r', 'd', $supportedRoutes, [], []),

    'packBytes32Validator' => static fn (#[\SensitiveParameter] mixed $val): string => PackValidators::bytes32('digest', $val),

    'packP2pkhPayloadOp' => static fn (ProtocolNetworkDefinition $net, #[\SensitiveParameter] array $in): array =>
        BitcoinPackOps::p2pkhPayload($in, ['version' => "\x00"], defaultBitcoinM07Wiring(), new RouteRuntimeContext($net, 'p2pkh', [$net->identifier => $net])),

    'btcAdmittedRequestNew' => static fn (#[\SensitiveParameter] mixed $xpub, #[\SensitiveParameter] mixed $path): BitcoinAdmittedRequest =>
        new BitcoinAdmittedRequest('mainnet', 'p2pkh', $xpub, $path),

    'btcResultNew' => static fn (#[\SensitiveParameter] mixed $address, #[\SensitiveParameter] mixed $path): BitcoinPublicAddressResult =>
        new BitcoinPublicAddressResult($address, 'mainnet', 'p2pkh', $path),
];
