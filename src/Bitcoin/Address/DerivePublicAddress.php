<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Bitcoin\Address;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Failure\SetupDiagnostic;
use PayCryptoMe\Primitives\Inspection\AssemblyInspectionView;
use PayCryptoMe\Primitives\Inspection\RouteInspectionView;
use PayCryptoMe\Primitives\Internal\Bitcoin\BitcoinInspectionMapper;
use PayCryptoMe\Primitives\Internal\Bitcoin\BitcoinPackBuilder;
use PayCryptoMe\Primitives\Internal\Core\CoreException;
use PayCryptoMe\Primitives\Internal\Core\CoreFailureReason;
use PayCryptoMe\Primitives\Internal\Core\ProtocolAssembly;
use PayCryptoMe\Primitives\Internal\Core\ProtocolPack;
use PayCryptoMe\Primitives\Internal\Shared\CoreProviderBridge;
use PayCryptoMe\Primitives\Provider\BitcoinProviders;

final readonly class DerivePublicAddress implements \Serializable
{
    /**
     * @param array<string, true> $activeRoutes
     */
    private function __construct(
        private ProtocolAssembly $assembly,
        private NetworkDefinitions $networks,
        private array $activeRoutes,
    ) {}

    /**
     * Builds the shipped release profile ('bitcoin-m06-p2pkh-v1') with default providers.
     *
     * @throws PrimitivesException ENVIRONMENT_FAILURE | INVALID_DEFINITION | INTERNAL_FAILURE
     */
    public static function default(): self
    {
        return self::withProviders(BitcoinProviders::default());
    }

    /**
     * Typed DI-friendly factory. Non-BitcoinProviders throws native \TypeError.
     * M06 ('bitcoin-m06-p2pkh-v1') rejects non-null SegwitV0KeyHashEncoder with INVALID_DEFINITION.
     *
     * @throws PrimitivesException ENVIRONMENT_FAILURE | INVALID_DEFINITION | INTERNAL_FAILURE
     */
    public static function withProviders(BitcoinProviders $providers): self
    {
        return self::fromPack(BitcoinPackBuilder::buildBitcoinM06P2pkhPack(), $providers);
    }

    private static function fromPack(ProtocolPack $pack, BitcoinProviders $providers): self
    {
        try {
            $wiring = CoreProviderBridge::buildWiring(
                $providers->sha256(),
                $providers->ripemd160(),
                $providers->hmacSha512(),
                $providers->secp256k1(),
                $providers->base58Check(),
                $providers->segwitV0KeyHashEncoder(),
            );
            $assembly = ProtocolAssembly::fromPack($pack, $wiring);
        } catch (PrimitivesException $e) {
            throw $e;
        } catch (CoreException $e) {
            throw self::translateCoreException($e);
        } catch (\Throwable) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }

        $activeRoutes = [];
        foreach ($assembly->supportedRoutes() as $rk) {
            $activeRoutes[$rk] = true;
        }

        return new self(
            $assembly,
            NetworkDefinitions::shipped(),
            $activeRoutes,
        );
    }

    /**
     * Strict M02 O06 validation prelude & execution order (1 -> 4b -> 11).
     *
     * @throws PrimitivesException
     * @throws \TypeError if $network is not a NetworkDefinition
     */
    public function derive(
        #[\SensitiveParameter]
        mixed $extendedPublicKey,
        #[\SensitiveParameter]
        mixed $relativePath,
        NetworkDefinition $network,
        mixed $policy,
    ): PublicAddressResult {
        // Stage 1: Shipped network equivalence (UNSUPPORTED_INTENT / INVALID_DEFINITION).
        $shippedNetwork = $this->networks->resolveEquivalent($network);

        // Stage 2: $relativePath shape & bounds (MALFORMED_INPUT on wrong type; PATH_BOUNDS on list/255/element bounds).
        if (!is_array($relativePath)) {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }
        if ($relativePath === [] || count($relativePath) > 255 || !array_is_list($relativePath)) {
            throw new PrimitivesException(FailureReason::PATH_BOUNDS);
        }
        $ownedPath = [];
        foreach ($relativePath as $coord) {
            if (!is_int($coord) || $coord < 0 || $coord > 2147483647) {
                throw new PrimitivesException(FailureReason::PATH_BOUNDS);
            }
            $ownedPath[] = $coord;
        }

        // Stage 3: $policy raw type & global allowlist AddressPolicy::ALL.
        if (!is_string($policy) || $policy === '') {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }
        if (!in_array($policy, AddressPolicy::ALL, true)) {
            throw new PrimitivesException(FailureReason::UNSUPPORTED_INTENT);
        }

        // Stage 4: $extendedPublicKey shape (non-empty printable non-whitespace ASCII \x21-\x7e, 1..160 bytes).
        if (
            !is_string($extendedPublicKey)
            || $extendedPublicKey === ''
            || strlen($extendedPublicKey) > 160
            || preg_match('/\A[\x21-\x7e]+\z/', $extendedPublicKey) !== 1
        ) {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }

        // Stage 4b: Active route check in release profile BEFORE Base58Check decode.
        $routeKey = $shippedNetwork->identifier . '/' . $policy;
        if (!isset($this->activeRoutes[$routeKey])) {
            throw new PrimitivesException(FailureReason::UNSUPPORTED_INTENT);
        }

        // Stages 5 -> 11 execute through ProtocolAssembly.
        try {
            $protocolNet = $this->assembly->boundNetwork($shippedNetwork->identifier);
            $result = $this->assembly->execute(
                $protocolNet,
                $policy,
                [
                    'extendedPublicKey' => $extendedPublicKey,
                    'relativePath' => $ownedPath,
                ],
            );
        } catch (PrimitivesException $e) {
            throw $e;
        } catch (CoreException $e) {
            throw self::translateCoreException($e);
        } catch (\Throwable) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }

        if (!$result instanceof PublicAddressResult) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }

        return $result;
    }

    /**
     * @throws PrimitivesException
     */
    public function inspect(): AssemblyInspectionView
    {
        try {
            return BitcoinInspectionMapper::mapAssembly($this->assembly->inspect());
        } catch (PrimitivesException $e) {
            throw $e;
        } catch (CoreException $e) {
            throw self::translateCoreException($e);
        } catch (\Throwable) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }
    }

    /**
     * Applies stages 1, 3, and 4b identically to derive().
     *
     * @throws PrimitivesException MALFORMED_INPUT | UNSUPPORTED_INTENT | INVALID_DEFINITION | INTERNAL_FAILURE
     * @throws \TypeError if $network is not a NetworkDefinition
     */
    public function inspectRoute(NetworkDefinition $network, mixed $policy): RouteInspectionView
    {
        // Stage 1: Shipped network equivalence.
        $shippedNetwork = $this->networks->resolveEquivalent($network);

        // Stage 3: $policy raw type & global allowlist AddressPolicy::ALL.
        if (!is_string($policy) || $policy === '') {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }
        if (!in_array($policy, AddressPolicy::ALL, true)) {
            throw new PrimitivesException(FailureReason::UNSUPPORTED_INTENT);
        }

        // Stage 4b: Active route check in release profile.
        $routeKey = $shippedNetwork->identifier . '/' . $policy;
        if (!isset($this->activeRoutes[$routeKey])) {
            throw new PrimitivesException(FailureReason::UNSUPPORTED_INTENT);
        }

        try {
            return BitcoinInspectionMapper::mapRoute($this->assembly->inspectRoute($routeKey));
        } catch (PrimitivesException $e) {
            throw $e;
        } catch (CoreException $e) {
            throw self::translateCoreException($e);
        } catch (\Throwable) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }
    }

    private static function translateCoreException(CoreException $e): PrimitivesException
    {
        return match ($e->reason) {
            CoreFailureReason::MALFORMED_INPUT => new PrimitivesException(FailureReason::MALFORMED_INPUT),
            CoreFailureReason::UNSUPPORTED_INTENT => new PrimitivesException(FailureReason::UNSUPPORTED_INTENT),
            CoreFailureReason::UNSUPPORTED_VERSION => new PrimitivesException(FailureReason::UNSUPPORTED_VERSION),
            CoreFailureReason::INCOMPATIBLE_INTENT => new PrimitivesException(FailureReason::INCOMPATIBLE_INTENT),
            CoreFailureReason::BOUNDS_EXCEEDED => new PrimitivesException(FailureReason::PATH_BOUNDS),
            CoreFailureReason::DERIVATION_REJECTED => new PrimitivesException(FailureReason::INVALID_CHILD),
            CoreFailureReason::INVALID_DEFINITION => new PrimitivesException(
                FailureReason::INVALID_DEFINITION,
                self::translateSetupDiagnostic($e),
            ),
            CoreFailureReason::ENVIRONMENT_FAILURE => new PrimitivesException(FailureReason::ENVIRONMENT_FAILURE),
            CoreFailureReason::PROVIDER_FAILURE => new PrimitivesException(FailureReason::PROVIDER_FAILURE),
            CoreFailureReason::INTERNAL_FAILURE => new PrimitivesException(FailureReason::INTERNAL_FAILURE),
        };
    }

    private static function translateSetupDiagnostic(CoreException $e): SetupDiagnostic
    {
        $d = $e->setupDiagnostic;
        if ($d === null) {
            return SetupDiagnostic::create(code: $e->detailCode ?? 'invalid-definition');
        }

        return SetupDiagnostic::create(
            code: $d->code,
            compositionId: $d->compositionId,
            field: $d->field,
            entryIndex: $d->entryIndex,
            duplicateEntryIndex: $d->duplicateEntryIndex,
            stepOrdinal: $d->stepOrdinal,
            occurrencePath: $d->occurrencePath,
            bindingSetId: $d->bindingSetId,
            rootCompositionId: $d->rootCompositionId,
        );
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \BadMethodCallException('DerivePublicAddress cannot be serialized.');
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('DerivePublicAddress cannot be unserialized.');
    }

    public function serialize(): ?string
    {
        throw new \BadMethodCallException('DerivePublicAddress cannot be serialized.');
    }

    public function unserialize(string $data): void
    {
        throw new \BadMethodCallException('DerivePublicAddress cannot be unserialized.');
    }
}
