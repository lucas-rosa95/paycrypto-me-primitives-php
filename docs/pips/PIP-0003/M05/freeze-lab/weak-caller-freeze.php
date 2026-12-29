<?php

declare(strict_types=0);

namespace PayCryptoMe\Primitives\FreezeLab\WeakCaller;

use PayCryptoMe\Primitives\FreezeLab\Bitcoin\Address\DerivePublicAddress;
use PayCryptoMe\Primitives\FreezeLab\Bitcoin\Address\NetworkDefinition;
use PayCryptoMe\Primitives\FreezeLab\Bitcoin\Address\NetworkDefinitions;
use PayCryptoMe\Primitives\FreezeLab\Bitcoin\Address\PublicAddressResult;
use PayCryptoMe\Primitives\FreezeLab\Failure\SetupDiagnostic;
use PayCryptoMe\Primitives\FreezeLab\Inspection\RouteInspectionView;
use PayCryptoMe\Primitives\FreezeLab\Provider\PointAdditionOutcome;

// Deliberate declare(strict_types=0) weak-caller verification harness for M05 Public API Freeze.
// Zero eval(): every closure below is compiled in genuine PHP weak-typing mode to verify that
// public mixed boundaries and class-typed parameters resist silent scalar/Stringable coercion
// while preserving #[\SensitiveParameter] stack-trace redaction under zend.exception_ignore_args=0.

$weakIntProbe = static fn (#[\SensitiveParameter] int $n): int => $n;
$weakStringProbe = static fn (#[\SensitiveParameter] string $s): string => $s;
$weakBoolProbe = static fn (#[\SensitiveParameter] bool $b): bool => $b;

return [
    'proveWeakInt' => static fn (#[\SensitiveParameter] mixed $value): int => $weakIntProbe($value),
    'proveWeakString' => static fn (#[\SensitiveParameter] mixed $value): string => $weakStringProbe($value),
    'proveWeakBool' => static fn (#[\SensitiveParameter] mixed $value): bool => $weakBoolProbe($value),

    'derive' => static fn (
        DerivePublicAddress $service,
        #[\SensitiveParameter] mixed $extendedPublicKey,
        #[\SensitiveParameter] mixed $relativePath,
        #[\SensitiveParameter] mixed $network,
        #[\SensitiveParameter] mixed $policy,
    ): PublicAddressResult => $service->derive($extendedPublicKey, $relativePath, $network, $policy),

    'inspectRoute' => static fn (
        DerivePublicAddress $service,
        #[\SensitiveParameter] mixed $network,
        #[\SensitiveParameter] mixed $policy,
    ): RouteInspectionView => $service->inspectRoute($network, $policy),

    'withProviders' => static fn (
        #[\SensitiveParameter] mixed $providers,
    ): DerivePublicAddress => DerivePublicAddress::withProviders($providers),

    'setupDiagnosticCreate' => static fn (
        #[\SensitiveParameter] mixed $code = 'invalid-definition',
        #[\SensitiveParameter] mixed $compositionId = null,
        #[\SensitiveParameter] mixed $field = null,
        #[\SensitiveParameter] mixed $entryIndex = null,
        #[\SensitiveParameter] mixed $duplicateEntryIndex = null,
        #[\SensitiveParameter] mixed $stepOrdinal = null,
        #[\SensitiveParameter] mixed $occurrencePath = null,
        #[\SensitiveParameter] mixed $bindingSetId = null,
        #[\SensitiveParameter] mixed $rootCompositionId = null,
    ): SetupDiagnostic => SetupDiagnostic::create(
        $code,
        $compositionId,
        $field,
        $entryIndex,
        $duplicateEntryIndex,
        $stepOrdinal,
        $occurrencePath,
        $bindingSetId,
        $rootCompositionId,
    ),

    'networkFromEntries' => static fn (
        #[\SensitiveParameter] mixed $entries,
    ): NetworkDefinition => NetworkDefinition::fromEntries($entries),

    'networksGet' => static fn (
        NetworkDefinitions $catalog,
        #[\SensitiveParameter] mixed $identifier,
    ): NetworkDefinition => $catalog->get($identifier),

    'networksResolveEquivalent' => static fn (
        NetworkDefinitions $catalog,
        #[\SensitiveParameter] mixed $network,
    ): NetworkDefinition => $catalog->resolveEquivalent($network),

    'publicVersionBytesForPolicy' => static fn (
        NetworkDefinition $network,
        #[\SensitiveParameter] mixed $policy,
    ): ?string => $network->publicVersionBytesForPolicy($policy),

    'policyForPublicVersionBytes' => static fn (
        NetworkDefinition $network,
        #[\SensitiveParameter] mixed $versionBytes,
    ): ?string => $network->policyForPublicVersionBytes($versionBytes),

    'pointOutcomeFinite' => static fn (
        #[\SensitiveParameter] mixed $compressedPublicKey,
    ): PointAdditionOutcome => PointAdditionOutcome::finite($compressedPublicKey),
];
