<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Shared;

use PayCryptoMe\Primitives\Internal\Core\CapabilityDescriptor;
use PayCryptoMe\Primitives\Internal\Core\CapabilityOwnership;
use PayCryptoMe\Primitives\Internal\Core\CoreException;
use PayCryptoMe\Primitives\Internal\Core\CoreFailureReason;
use PayCryptoMe\Primitives\Internal\Core\CoreGuards;
use PayCryptoMe\Primitives\Internal\Core\GenericProviderWiring;
use PayCryptoMe\Primitives\Internal\Core\LineageFact;
use PayCryptoMe\Primitives\Internal\Core\ProtocolNetworkDefinition;
use PayCryptoMe\Primitives\Internal\Core\ProviderBoundary;
use PayCryptoMe\Primitives\Internal\Core\ProviderBoundaryKind;
use PayCryptoMe\Primitives\Internal\Core\RouteRuntimeContext;
use PayCryptoMe\Primitives\Internal\Core\SecurityTier;
use PayCryptoMe\Primitives\Provider\Base58Check;
use PayCryptoMe\Primitives\Provider\HmacSha512;
use PayCryptoMe\Primitives\Provider\PointAdditionOutcome;
use PayCryptoMe\Primitives\Provider\Ripemd160;
use PayCryptoMe\Primitives\Provider\Secp256k1PointOperations;
use PayCryptoMe\Primitives\Provider\Sha256;

/**
 * @internal
 */
final class Bip32PackOps
{
    private const string SECP256K1_N_BIN = "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xba\xae\xdc\xe6\xaf\x48\xa0\x3b\xbf\xd2\x5e\x8c\xd0\x36\x41\x41";

    private function __construct() {}

    /**
     * @param array<string, ProtocolNetworkDefinition> $allNetworks
     * @return array<string, mixed>
     */
    public static function entryAdapter(
        ProtocolNetworkDefinition $boundNet,
        string $policy,
        #[\SensitiveParameter]
        mixed $request,
        array $allNetworks,
    ): array {
        if ($allNetworks === []) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-request-envelope');
        }
        if ($request instanceof ExtendedPublicKeyRequest) {
            if ($request->networkId !== $boundNet->identifier || $request->policy !== $policy) {
                throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-request-envelope');
            }
            if ($request->extendedPublicKey === '' || strlen($request->extendedPublicKey) > 160) {
                throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-extended-key');
            }

            return [
                'rootInputs' => ['request' => $request],
                'rootParams' => ['network' => $boundNet],
                'contextMeta' => ['expectedPath' => $request->relativePath],
            ];
        }
        if (
            !is_array($request)
            || !array_key_exists('extendedPublicKey', $request)
            || !array_key_exists('relativePath', $request)
        ) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-request-envelope');
        }
        $relativePath = $request['relativePath'];
        if (!is_array($relativePath)) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-relative-path-type');
        }
        if ($relativePath === [] || count($relativePath) > 255 || !array_is_list($relativePath)) {
            throw new CoreException(CoreFailureReason::BOUNDS_EXCEEDED, 'path-bounds');
        }
        $ownedPath = [];
        foreach ($relativePath as $coord) {
            if (!is_int($coord) || $coord < 0 || $coord > 2147483647) {
                throw new CoreException(CoreFailureReason::BOUNDS_EXCEEDED, 'path-bounds');
            }
            $ownedPath[] = $coord;
        }
        $xpub = $request['extendedPublicKey'];
        if (!is_string($xpub) || $xpub === '' || strlen($xpub) > 160) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-extended-key');
        }
        $admitted = ExtendedPublicKeyRequest::fromValidated($boundNet->identifier, $policy, $xpub, $ownedPath);

        return [
            'rootInputs' => ['request' => $admitted],
            'rootParams' => ['network' => $boundNet],
            'contextMeta' => ['expectedPath' => $ownedPath],
        ];
    }

    /**
     * Clean-port atomic BIP32 extended-key admission (stages 5 -> 8).
     * Calls Base58Check::decode and Secp256k1PointOperations::admit through Policy P3
     * INPUT_ADMITTING boundaries via CoreProviderBridge.
     *
     * @param array<string, mixed> $in
     * @param array<string, mixed> $params
     * @return array{node: ExtendedPublicNode}
     */
    public static function admitKey(
        #[\SensitiveParameter]
        array $in,
        #[\SensitiveParameter]
        array $params,
        #[\SensitiveParameter]
        GenericProviderWiring $wiring,
        #[\SensitiveParameter]
        RouteRuntimeContext $ctx,
    ): array {
        $req = $in['request'] ?? null;
        $net = $params['network'] ?? null;
        if (!$req instanceof ExtendedPublicKeyRequest || !$net instanceof ProtocolNetworkDefinition) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'invalid-admit-args');
        }
        $b58 = $wiring->get(ProviderContractId::BASE58CHECK->value);
        $ecc = $wiring->get(ProviderContractId::SECP256K1_POINT_OPS->value);
        if (!$b58 instanceof Base58Check || !$ecc instanceof Secp256k1PointOperations) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'invalid-provider-contract');
        }

        // Stage 5: Base58Check decode -> exact 78-byte BIP32 payload + root metadata.
        $decoded = ProviderBoundary::call(
            ProviderBoundaryKind::INPUT_ADMITTING,
            static fn(): string => $b58->decode($req->extendedPublicKey),
        );
        if ($decoded === '') {
            throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
        }
        if (strlen($decoded) !== 78) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-bip32-length');
        }

        $versionBin = substr($decoded, 0, 4);
        $depth = ord($decoded[4]);
        $parentFp = substr($decoded, 5, 4);
        $unpacked = unpack('Nnum', substr($decoded, 9, 4));
        if (!is_array($unpacked) || !isset($unpacked['num']) || !is_int($unpacked['num'])) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'unpack-failed');
        }
        $childNum = $unpacked['num'];
        $chainCode = substr($decoded, 13, 32);
        $rawPubKey = substr($decoded, 45, 33);

        if ($depth === 0 && ($parentFp !== "\x00\x00\x00\x00" || $childNum !== 0)) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-depth0-metadata');
        }

        // Stage 6: 4-byte public version lookup across shipped network map BEFORE point validation.
        $versionHex = bin2hex($versionBin);
        $mappedPolicyOnBoundNet = null;
        foreach ($net->allPolicyMetadata() as $pol => $meta) {
            if (($meta['publicVersion'] ?? null) === $versionHex) {
                $mappedPolicyOnBoundNet = $pol;
                break;
            }
        }
        $versionRecognized = $mappedPolicyOnBoundNet !== null;
        if (!$versionRecognized) {
            foreach ($ctx->allNetworks as $admittedNet) {
                foreach ($admittedNet->allPolicyMetadata() as $meta) {
                    if (($meta['publicVersion'] ?? null) === $versionHex) {
                        $versionRecognized = true;
                        break 2;
                    }
                }
            }
        }
        if (!$versionRecognized) {
            throw new CoreException(CoreFailureReason::UNSUPPORTED_VERSION);
        }

        // Stage 7: Secp256k1 point admission BEFORE network/policy compatibility.
        if ($rawPubKey[0] !== "\x02" && $rawPubKey[0] !== "\x03") {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-compressed-prefix');
        }
        $admittedKey = ProviderBoundary::call(
            ProviderBoundaryKind::INPUT_ADMITTING,
            static fn(): string => $ecc->admit($rawPubKey),
        );
        if (strlen($admittedKey) !== 33 || $admittedKey !== $rawPubKey) {
            throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
        }

        // Stage 8: Network & policy compatibility.
        if ($mappedPolicyOnBoundNet === null || $mappedPolicyOnBoundNet !== $req->policy) {
            throw new CoreException(CoreFailureReason::INCOMPATIBLE_INTENT, 'policy-version-mismatch');
        }

        return [
            'node' => new ExtendedPublicNode(
                $versionBin,
                $depth,
                $parentFp,
                $childNum,
                $chainCode,
                $admittedKey,
            ),
        ];
    }

    /**
     * Iterative CKDpub derivation (stages 9 -> 10) using single-parse Secp256k1PointOperations::addScalar.
     *
     * @param array<string, mixed> $in
     * @param array<string, mixed> $params
     * @return array{node: ExtendedPublicNode}
     */
    public static function ckdPath(
        #[\SensitiveParameter]
        array $in,
        #[\SensitiveParameter]
        array $params,
        #[\SensitiveParameter]
        GenericProviderWiring $wiring,
        #[\SensitiveParameter]
        RouteRuntimeContext $ctx,
    ): array {
        $parent = $in['parent'] ?? null;
        $path = $in['path'] ?? null;
        if (
            $params !== []
            || $ctx->policy === ''
            || !$parent instanceof ExtendedPublicNode
            || !is_array($path)
            || $path === []
            || !array_is_list($path)
        ) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'invalid-ckd-args');
        }

        // Stage 9: Remaining BIP32 depth guard BEFORE any HMAC call.
        $steps = count($path);
        if ($steps > 255 - $parent->depth) {
            throw new CoreException(CoreFailureReason::BOUNDS_EXCEEDED, 'remaining-depth-exceeded');
        }

        $hmac = $wiring->get(ProviderContractId::HMAC_SHA512->value);
        $sha = $wiring->get(ProviderContractId::SHA256->value);
        $ripe = $wiring->get(ProviderContractId::RIPEMD160->value);
        $ecc = $wiring->get(ProviderContractId::SECP256K1_POINT_OPS->value);
        if (
            !$hmac instanceof HmacSha512
            || !$sha instanceof Sha256
            || !$ripe instanceof Ripemd160
            || !$ecc instanceof Secp256k1PointOperations
        ) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'invalid-provider-contract');
        }

        $curPubKey = $parent->publicKey;
        $curChainCode = $parent->chainCode;
        $curDepth = $parent->depth;
        $parentFp = $parent->parentFingerprint;
        $lastChild = $parent->childNumber;

        // Stage 10: Exact-path iterative CKDpub derivation.
        foreach ($path as $idx => $coord) {
            if (!is_int($coord) || $coord < 0 || $coord > 2147483647) {
                throw new CoreException(CoreFailureReason::BOUNDS_EXCEEDED, 'path-bounds');
            }
            $hmacOut = ProviderBoundary::call(
                ProviderBoundaryKind::INTERNAL_STAGE,
                static fn(): string => $hmac->mac($curChainCode, $curPubKey . pack('N', $coord)),
            );
            if (strlen($hmacOut) !== 64) {
                throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
            }
            $il = substr($hmacOut, 0, 32);
            $ir = substr($hmacOut, 32, 32);

            if (strcmp($il, self::SECP256K1_N_BIN) >= 0) {
                throw new CoreException(CoreFailureReason::DERIVATION_REJECTED, 'invalid-child');
            }

            $outcome = ProviderBoundary::call(
                ProviderBoundaryKind::INTERNAL_STAGE,
                static fn(): PointAdditionOutcome => $ecc->addScalar($curPubKey, $il),
            );
            if ($outcome->isInfinity()) {
                throw new CoreException(CoreFailureReason::DERIVATION_REJECTED, 'invalid-child');
            }
            $nextPubKey = $outcome->compressedPublicKey();

            if ($idx === $steps - 1) {
                $fpSha = ProviderBoundary::call(
                    ProviderBoundaryKind::INTERNAL_STAGE,
                    static fn(): string => $sha->hash($curPubKey),
                );
                if (strlen($fpSha) !== 32) {
                    throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
                }
                $fpRipe = ProviderBoundary::call(
                    ProviderBoundaryKind::INTERNAL_STAGE,
                    static fn(): string => $ripe->hash($fpSha),
                );
                if (strlen($fpRipe) !== 20) {
                    throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
                }
                $parentFp = substr($fpRipe, 0, 4);
            }

            $curPubKey = $nextPubKey;
            $curChainCode = $ir;
            ++$curDepth;
            $lastChild = $coord;
        }

        $derived = new ExtendedPublicNode(
            $parent->version,
            $curDepth,
            $parentFp,
            $lastChild,
            $curChainCode,
            $curPubKey,
        );

        return ['node' => $derived];
    }

    /**
     * @param array<string, LineageFact> $inFacts
     * @param array<string, LineageFact> $paramFacts
     * @return array<string, LineageFact>
     */
    public static function linAdmitKey(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
    {
        if ($policy === '') {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'empty-policy');
        }

        return [
            'node' => new LineageFact(
                type: 'admitted-public-node',
                originId: 'out:' . $nodeKey . ':node',
                sourceOrigins: CoreGuards::mergeSourceOrigins($inFacts, $paramFacts),
                networkOrigins: CoreGuards::mergeNetworkOrigins($inFacts, $paramFacts),
                sensitivity: SecurityTier::PUBLIC_ONLY,
                tags: ['requestOrigin' => $inFacts['request']->originId],
            ),
        ];
    }

    /**
     * @param array<string, LineageFact> $inFacts
     * @param array<string, LineageFact> $paramFacts
     * @return array<string, LineageFact>
     */
    public static function linCkdPath(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
    {
        if ($policy === '') {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'empty-policy');
        }

        return [
            'node' => new LineageFact(
                type: 'derived-public-node',
                originId: 'out:' . $nodeKey . ':node',
                sourceOrigins: CoreGuards::mergeSourceOrigins($inFacts, $paramFacts),
                networkOrigins: CoreGuards::mergeNetworkOrigins($inFacts, $paramFacts),
                sensitivity: SecurityTier::PUBLIC_ONLY,
                subjectType: 'derived-compressed-public-key',
                tags: ['requestOrigin' => $inFacts['parent']->tags['requestOrigin'] ?? null],
            ),
        ];
    }

    /** @return array<string, CapabilityDescriptor> */
    public static function sharedCapabilities(): array
    {
        return [
            'extended-public-key-admission' => new CapabilityDescriptor(
                id: 'extended-public-key-admission',
                ownership: CapabilityOwnership::OWNED,
                providerContracts: [ProviderContractId::BASE58CHECK->value, ProviderContractId::SECP256K1_POINT_OPS->value],
                inputs: ['request' => ['admitted-public-request' => true]],
                parameters: ['network' => ['network-context' => true]],
                outputs: ['node' => 'admitted-public-node'],
                handler: [self::class, 'admitKey'],
                outputValidator: [SharedPackValidators::class, 'extendedNode'],
                lineageTransfer: [self::class, 'linAdmitKey'],
            ),
            'ckd-public-path' => new CapabilityDescriptor(
                id: 'ckd-public-path',
                ownership: CapabilityOwnership::OWNED,
                providerContracts: [
                    ProviderContractId::HMAC_SHA512->value,
                    ProviderContractId::SHA256->value,
                    ProviderContractId::RIPEMD160->value,
                    ProviderContractId::SECP256K1_POINT_OPS->value,
                ],
                inputs: ['parent' => ['admitted-public-node' => true], 'path' => ['admitted-relative-path' => true]],
                parameters: [],
                outputs: ['node' => 'derived-public-node'],
                handler: [self::class, 'ckdPath'],
                outputValidator: [SharedPackValidators::class, 'extendedNode'],
                lineageTransfer: [self::class, 'linCkdPath'],
            ),
            'sha256' => new CapabilityDescriptor(
                id: 'sha256',
                ownership: CapabilityOwnership::DELEGATED,
                providerContracts: [ProviderContractId::SHA256->value],
                inputs: ['bytes' => [
                    'bytes' => true,
                    'derived-compressed-public-key' => true,
                    'witness-v0-keyhash-script' => true,
                    'sha256-digest' => true,
                    'hash160-digest' => true,
                ]],
                parameters: [],
                outputs: ['digest' => 'sha256-digest'],
                handler: [HashPackOps::class, 'sha256'],
                outputValidator: [SharedPackValidators::class, 'bytes32'],
                lineageTransfer: [HashPackOps::class, 'linSha256'],
            ),
            'ripemd160' => new CapabilityDescriptor(
                id: 'ripemd160',
                ownership: CapabilityOwnership::DELEGATED,
                providerContracts: [ProviderContractId::RIPEMD160->value],
                inputs: ['bytes' => ['sha256-digest' => true]],
                parameters: [],
                outputs: ['digest' => 'hash160-digest'],
                handler: [HashPackOps::class, 'ripemd160'],
                outputValidator: [SharedPackValidators::class, 'bytes20'],
                lineageTransfer: [HashPackOps::class, 'linRipemd160'],
            ),
        ];
    }

    /** @return array<string, array<string, string>> */
    public static function sharedProjections(): array
    {
        return [
            'admitted-public-request' => ['relativePath' => 'admitted-relative-path'],
            'derived-public-node' => ['publicKey' => 'derived-compressed-public-key'],
        ];
    }
}
