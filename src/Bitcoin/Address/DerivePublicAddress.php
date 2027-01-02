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
use PayCryptoMe\Primitives\Internal\Shared\CoreProviderBridge;
use PayCryptoMe\Primitives\Internal\Shared\ExtendedPublicKeyRequest;
use PayCryptoMe\Primitives\Provider\BitcoinProviders;

final readonly class DerivePublicAddress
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
        try {
            $pack = BitcoinPackBuilder::buildBitcoinM06P2pkhPack();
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
            throw new PrimitivesException($e->reason, $e->setupDiagnostic);
        } catch (CoreException $e) {
            [$reason, $diagnostic] = self::translateCoreException($e);

            throw new PrimitivesException($reason, $diagnostic);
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
     * Wrong PHP parameter types throw native \TypeError.
     *
     * @param list<int> $relativePath Non-empty list of 1..255 non-hardened child indices (0..2147483647).
     * @throws PrimitivesException
     */
    public function derive(
        #[\SensitiveParameter]
        string $extendedPublicKey,
        #[\SensitiveParameter]
        array $relativePath,
        BitcoinNetwork|NetworkDefinition $network,
        AddressPolicy $policy,
    ): PublicAddressResult {
        // Stage 1: Shipped network resolution / equivalence (UNSUPPORTED_INTENT / INVALID_DEFINITION).
        $shippedNetwork = $network instanceof BitcoinNetwork
            ? $this->networks->get($network)
            : $this->networks->resolveEquivalent($network);

        // Stage 2: $relativePath shape & bounds (PATH_BOUNDS on empty/list/255/element bounds).
        $ownedPath = self::validateRelativePath($relativePath);

        // Stage 3: $policy is natively typed as AddressPolicy enum.
        $policyValue = $policy->value;

        // Stage 4: $extendedPublicKey shape (non-empty printable non-whitespace ASCII \x21-\x7e, 1..160 bytes).
        if (
            $extendedPublicKey === ''
            || strlen($extendedPublicKey) > 160
            || preg_match('/\A[\x21-\x7e]+\z/', $extendedPublicKey) !== 1
        ) {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }

        // Stage 4b: Active route check in release profile BEFORE Base58Check decode.
        $routeKey = $shippedNetwork->identifier . '/' . $policyValue;
        if (!isset($this->activeRoutes[$routeKey])) {
            throw new PrimitivesException(FailureReason::UNSUPPORTED_INTENT);
        }

        // Stages 5 -> 11 execute through ProtocolAssembly.
        try {
            $protocolNet = $this->assembly->boundNetwork($shippedNetwork->identifier);
            $result = $this->assembly->execute(
                $protocolNet,
                $policyValue,
                ExtendedPublicKeyRequest::fromValidated(
                    $shippedNetwork->identifier,
                    $policyValue,
                    $extendedPublicKey,
                    $ownedPath,
                ),
            );
        } catch (PrimitivesException $e) {
            throw new PrimitivesException($e->reason, $e->setupDiagnostic);
        } catch (CoreException $e) {
            [$reason, $diagnostic] = self::translateCoreException($e);

            throw new PrimitivesException($reason, $diagnostic);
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
            throw new PrimitivesException($e->reason, $e->setupDiagnostic);
        } catch (CoreException $e) {
            [$reason, $diagnostic] = self::translateCoreException($e);

            throw new PrimitivesException($reason, $diagnostic);
        } catch (\Throwable) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }
    }

    /**
     * Applies stages 1, 3, and 4b identically to derive().
     * Wrong PHP parameter types throw native \TypeError.
     *
     * @throws PrimitivesException UNSUPPORTED_INTENT | INVALID_DEFINITION | INTERNAL_FAILURE
     */
    public function inspectRoute(BitcoinNetwork|NetworkDefinition $network, AddressPolicy $policy): RouteInspectionView
    {
        // Stage 1: Shipped network resolution / equivalence.
        $shippedNetwork = $network instanceof BitcoinNetwork
            ? $this->networks->get($network)
            : $this->networks->resolveEquivalent($network);

        // Stage 4b: Active route check in release profile.
        $routeKey = $shippedNetwork->identifier . '/' . $policy->value;
        if (!isset($this->activeRoutes[$routeKey])) {
            throw new PrimitivesException(FailureReason::UNSUPPORTED_INTENT);
        }

        try {
            return BitcoinInspectionMapper::mapRoute($this->assembly->inspectRoute($routeKey));
        } catch (PrimitivesException $e) {
            throw new PrimitivesException($e->reason, $e->setupDiagnostic);
        } catch (CoreException $e) {
            [$reason, $diagnostic] = self::translateCoreException($e);

            throw new PrimitivesException($reason, $diagnostic);
        } catch (\Throwable) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }
    }

    /**
     * @param array<mixed> $relativePath
     * @return non-empty-list<int>
     */
    private static function validateRelativePath(
        #[\SensitiveParameter]
        array $relativePath,
    ): array {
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

        return $ownedPath;
    }

    /**
     * @return array{0: FailureReason, 1: ?SetupDiagnostic}
     */
    private static function translateCoreException(CoreException $e): array
    {
        return match ($e->reason) {
            CoreFailureReason::MALFORMED_INPUT => [FailureReason::MALFORMED_INPUT, null],
            CoreFailureReason::UNSUPPORTED_INTENT => [FailureReason::UNSUPPORTED_INTENT, null],
            CoreFailureReason::UNSUPPORTED_VERSION => [FailureReason::UNSUPPORTED_VERSION, null],
            CoreFailureReason::INCOMPATIBLE_INTENT => [FailureReason::INCOMPATIBLE_INTENT, null],
            CoreFailureReason::BOUNDS_EXCEEDED => [FailureReason::PATH_BOUNDS, null],
            CoreFailureReason::DERIVATION_REJECTED => [FailureReason::INVALID_CHILD, null],
            CoreFailureReason::INVALID_DEFINITION => [
                FailureReason::INVALID_DEFINITION,
                self::translateSetupDiagnostic($e),
            ],
            CoreFailureReason::ENVIRONMENT_FAILURE => [FailureReason::ENVIRONMENT_FAILURE, null],
            CoreFailureReason::PROVIDER_FAILURE => [FailureReason::PROVIDER_FAILURE, null],
            CoreFailureReason::INTERNAL_FAILURE => [FailureReason::INTERNAL_FAILURE, null],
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
            field: $d->field,
            entryIndex: $d->entryIndex,
            duplicateEntryIndex: $d->duplicateEntryIndex,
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
}
