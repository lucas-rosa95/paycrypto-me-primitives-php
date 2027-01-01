<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Bitcoin;

use PayCryptoMe\Primitives\Bitcoin\Address\AddressPolicy;
use PayCryptoMe\Primitives\Bitcoin\Address\PublicAddressResult;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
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
use PayCryptoMe\Primitives\Internal\Shared\ExtendedPublicKeyRequest;
use PayCryptoMe\Primitives\Provider\Base58Check;
use PayCryptoMe\Primitives\Provider\SegwitV0KeyHashEncoder;

/**
 * @internal
 */
final class BitcoinPackOps
{
    private function __construct() {}

    public static function validateResultPort(
        string $port,
        #[\SensitiveParameter]
        mixed $val,
    ): PublicAddressResult {
        return ($val instanceof PublicAddressResult && $port !== '')
            ? $val
            : throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
    }

    /**
     * @param array<string, mixed> $exports
     * @param array<string, mixed> $meta
     */
    public static function resultAdapter(
        #[\SensitiveParameter]
        array $exports,
        ProtocolNetworkDefinition $net,
        string $policy,
        #[\SensitiveParameter]
        array $meta,
    ): PublicAddressResult {
        $res = $exports['result'] ?? null;
        if (
            !$res instanceof PublicAddressResult
            || $res->networkId !== $net->identifier
            || $res->policy->value !== $policy
            || !isset($meta['expectedPath'])
            || $res->relativePath !== $meta['expectedPath']
        ) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'invalid-result-object');
        }

        return $res;
    }

    /**
     * @param array<string, mixed> $in
     * @param array<string, mixed> $params
     * @return array{payload: string}
     */
    public static function p2pkhPayload(
        #[\SensitiveParameter]
        array $in,
        #[\SensitiveParameter]
        array $params,
        #[\SensitiveParameter]
        GenericProviderWiring $wiring,
        #[\SensitiveParameter]
        RouteRuntimeContext $ctx,
    ): array {
        $kh = $in['keyHash'] ?? null;
        $ver = $params['version'] ?? null;
        if ($ctx->policy === '' || !is_string($kh) || strlen($kh) !== 20 || !is_string($ver) || strlen($ver) !== 1) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
        }

        return ['payload' => $ver . $kh];
    }

    /**
     * @param array<string, mixed> $in
     * @param array<string, mixed> $params
     * @return array{script: string}
     */
    public static function witnessV0Script(
        #[\SensitiveParameter]
        array $in,
        #[\SensitiveParameter]
        array $params,
        #[\SensitiveParameter]
        GenericProviderWiring $wiring,
        #[\SensitiveParameter]
        RouteRuntimeContext $ctx,
    ): array {
        $kh = $in['keyHash'] ?? null;
        if ($params !== [] || $ctx->policy === '' || !is_string($kh) || strlen($kh) !== 20) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
        }

        return ['script' => "\x00\x14" . $kh];
    }

    /**
     * @param array<string, mixed> $in
     * @param array<string, mixed> $params
     * @return array{payload: string}
     */
    public static function p2shPayload(
        #[\SensitiveParameter]
        array $in,
        #[\SensitiveParameter]
        array $params,
        #[\SensitiveParameter]
        GenericProviderWiring $wiring,
        #[\SensitiveParameter]
        RouteRuntimeContext $ctx,
    ): array {
        $sh = $in['scriptHash'] ?? null;
        $ver = $params['version'] ?? null;
        if ($ctx->policy === '' || !is_string($sh) || strlen($sh) !== 20 || !is_string($ver) || strlen($ver) !== 1) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
        }

        return ['payload' => $ver . $sh];
    }

    /**
     * @param array<string, mixed> $in
     * @param array<string, mixed> $params
     * @return array{address: string}
     */
    public static function base58Encode(
        #[\SensitiveParameter]
        array $in,
        #[\SensitiveParameter]
        array $params,
        #[\SensitiveParameter]
        GenericProviderWiring $wiring,
        #[\SensitiveParameter]
        RouteRuntimeContext $ctx,
    ): array {
        $payload = $in['payload'] ?? null;
        if (!is_string($payload) || $payload === '' || $params !== [] || $ctx->policy === '') {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
        }
        $b58 = $wiring->get('base58check');
        if (!$b58 instanceof Base58Check) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'invalid-provider-contract');
        }
        $address = ProviderBoundary::call(
            ProviderBoundaryKind::INTERNAL_STAGE,
            static fn(): string => $b58->encode($payload),
        );
        if (preg_match('/\A[1-9A-HJ-NP-Za-km-z]{25,35}\z/', $address) !== 1) {
            throw new CoreException(CoreFailureReason::PROVIDER_FAILURE, 'malformed-base58-address');
        }

        return ['address' => $address];
    }

    /**
     * @param array<string, mixed> $in
     * @param array<string, mixed> $params
     * @return array{address: string}
     */
    public static function segwitV0Encode(
        #[\SensitiveParameter]
        array $in,
        #[\SensitiveParameter]
        array $params,
        #[\SensitiveParameter]
        GenericProviderWiring $wiring,
        #[\SensitiveParameter]
        RouteRuntimeContext $ctx,
    ): array {
        $hrp = $params['hrp'] ?? null;
        $program = $in['program'] ?? null;
        if (!is_string($hrp) || $hrp === '' || !is_string($program) || strlen($program) !== 20 || $ctx->policy === '') {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
        }
        $segwit = $wiring->get('segwit-v0-keyhash-encoder');
        if (!$segwit instanceof SegwitV0KeyHashEncoder) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'invalid-provider-contract');
        }
        $address = ProviderBoundary::call(
            ProviderBoundaryKind::INTERNAL_STAGE,
            static fn(): string => $segwit->encode($hrp, $program),
        );
        if (
            strlen($address) !== strlen($hrp) + 40
            || !str_starts_with($address, $hrp . '1q')
            || preg_match('/\A[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{38}\z/', substr($address, strlen($hrp) + 2)) !== 1
        ) {
            throw new CoreException(CoreFailureReason::PROVIDER_FAILURE, 'malformed-bech32-address');
        }

        return ['address' => $address];
    }

    /**
     * Reads ONLY ExtendedPublicKeyRequest and encoded address to construct
     * Bitcoin\Address\PublicAddressResult (matching Candidate A's 5-step flow, zero side-channel).
     *
     * @param array<string, mixed> $in
     * @param array<string, mixed> $params
     * @return array{result: PublicAddressResult}
     */
    public static function publicAddressResult(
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
        $addr = $in['address'] ?? null;
        if ($params !== [] || !$req instanceof ExtendedPublicKeyRequest || !is_string($addr) || $addr === '') {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
        }
        if ($req->networkId !== $ctx->network->identifier || $req->policy !== $ctx->policy) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'context-mismatch');
        }
        $policy = AddressPolicy::tryFrom($req->policy);
        if ($policy === null) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'invalid-public-address-policy');
        }
        try {
            $result = new PublicAddressResult(
                address: $addr,
                networkId: $req->networkId,
                policy: $policy,
                relativePath: $req->relativePath,
            );
        } catch (PrimitivesException) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'invalid-public-address-result');
        }

        return ['result' => $result];
    }

    /**
     * @param array<string, LineageFact> $inFacts
     * @param array<string, LineageFact> $paramFacts
     * @return array<string, LineageFact>
     */
    public static function linP2pkhPayload(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
    {
        if ($policy === '' || $inFacts['keyHash']->subjectType !== 'derived-compressed-public-key') {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-key-hash-lineage');
        }

        return [
            'payload' => new LineageFact(
                type: 'p2pkh-payload',
                originId: 'out:' . $nodeKey . ':payload',
                sourceOrigins: CoreGuards::mergeSourceOrigins($inFacts, $paramFacts),
                networkOrigins: CoreGuards::mergeNetworkOrigins($inFacts, $paramFacts),
                sensitivity: SecurityTier::PUBLIC_ONLY,
                terminalPolicy: AddressPolicy::P2PKH->value,
                tags: $inFacts['keyHash']->tags,
            ),
        ];
    }

    /**
     * @param array<string, LineageFact> $inFacts
     * @param array<string, LineageFact> $paramFacts
     * @return array<string, LineageFact>
     */
    public static function linWitnessV0Script(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
    {
        if ($policy === '' || $inFacts['keyHash']->subjectType !== 'derived-compressed-public-key') {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-key-hash-lineage');
        }

        return [
            'script' => new LineageFact(
                type: 'witness-v0-keyhash-script',
                originId: 'out:' . $nodeKey . ':script',
                sourceOrigins: CoreGuards::mergeSourceOrigins($inFacts, $paramFacts),
                networkOrigins: CoreGuards::mergeNetworkOrigins($inFacts, $paramFacts),
                sensitivity: SecurityTier::PUBLIC_ONLY,
                subjectType: 'key-hash160-digest',
                tags: $inFacts['keyHash']->tags,
            ),
        ];
    }

    /**
     * @param array<string, LineageFact> $inFacts
     * @param array<string, LineageFact> $paramFacts
     * @return array<string, LineageFact>
     */
    public static function linP2shPayload(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
    {
        if ($policy === '' || $inFacts['scriptHash']->subjectType !== 'witness-v0-keyhash-script') {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-script-hash-lineage');
        }

        return [
            'payload' => new LineageFact(
                type: 'p2sh-payload',
                originId: 'out:' . $nodeKey . ':payload',
                sourceOrigins: CoreGuards::mergeSourceOrigins($inFacts, $paramFacts),
                networkOrigins: CoreGuards::mergeNetworkOrigins($inFacts, $paramFacts),
                sensitivity: SecurityTier::PUBLIC_ONLY,
                terminalPolicy: AddressPolicy::P2SH_P2WPKH->value,
                tags: $inFacts['scriptHash']->tags,
            ),
        ];
    }

    /**
     * @param array<string, LineageFact> $inFacts
     * @param array<string, LineageFact> $paramFacts
     * @return array<string, LineageFact>
     */
    public static function linBase58Encode(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
    {
        if ($policy === '') {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'empty-policy');
        }

        return [
            'address' => new LineageFact(
                type: 'address-text',
                originId: 'out:' . $nodeKey . ':address',
                sourceOrigins: CoreGuards::mergeSourceOrigins($inFacts, $paramFacts),
                networkOrigins: CoreGuards::mergeNetworkOrigins($inFacts, $paramFacts),
                sensitivity: SecurityTier::PUBLIC_ONLY,
                terminalPolicy: $inFacts['payload']->terminalPolicy,
                tags: $inFacts['payload']->tags,
            ),
        ];
    }

    /**
     * @param array<string, LineageFact> $inFacts
     * @param array<string, LineageFact> $paramFacts
     * @return array<string, LineageFact>
     */
    public static function linSegwitV0Encode(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
    {
        if ($policy === '' || $inFacts['program']->subjectType !== 'derived-compressed-public-key') {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-witness-program-lineage');
        }

        return [
            'address' => new LineageFact(
                type: 'address-text',
                originId: 'out:' . $nodeKey . ':address',
                sourceOrigins: CoreGuards::mergeSourceOrigins($inFacts, $paramFacts),
                networkOrigins: CoreGuards::mergeNetworkOrigins($inFacts, $paramFacts),
                sensitivity: SecurityTier::PUBLIC_ONLY,
                terminalPolicy: AddressPolicy::P2WPKH->value,
                tags: $inFacts['program']->tags,
            ),
        ];
    }

    /**
     * @param array<string, LineageFact> $inFacts
     * @param array<string, LineageFact> $paramFacts
     * @return array<string, LineageFact>
     */
    public static function linPublicAddressResult(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
    {
        $addrFact = $inFacts['address'];
        $reqFact = $inFacts['request'];
        if ($policy === '' || ($addrFact->tags['requestOrigin'] ?? null) !== $reqFact->originId) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'mismatched-request-context');
        }
        if ($addrFact->networkOrigins === []) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'mismatched-network-context');
        }

        return [
            'result' => new LineageFact(
                type: 'public-address-result',
                originId: 'out:' . $nodeKey . ':result',
                sourceOrigins: CoreGuards::mergeSourceOrigins($inFacts, $paramFacts),
                networkOrigins: CoreGuards::mergeNetworkOrigins($inFacts, $paramFacts),
                sensitivity: SecurityTier::PUBLIC_ONLY,
                terminalPolicy: $addrFact->terminalPolicy,
                tags: ['requestOrigin' => $reqFact->originId],
            ),
        ];
    }

    /**
     * @param array<string, LineageFact> $exports
     * @param array<string, string> $rootIn
     * @param array<string, string> $rootParams
     */
    public static function verifyHash160Export(
        #[\SensitiveParameter]
        array $exports,
        array $rootIn,
        array $rootParams,
        string $policy,
    ): void {
        if ($rootParams !== [] || $policy === '' || ($exports['digest']->tags['subjectOrigin'] ?? null) !== $rootIn['bytes']) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-hash160-lineage');
        }
    }

    /**
     * @param array<string, LineageFact> $exports
     * @param array<string, string> $rootIn
     * @param array<string, string> $rootParams
     */
    public static function verifyKeyHashAddressExport(
        #[\SensitiveParameter]
        array $exports,
        array $rootIn,
        array $rootParams,
        string $policy,
    ): void {
        $fact = $exports['address'];
        if (!isset($rootIn['keyHash']) || $fact->networkOrigins !== [$rootParams['network']]) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'mismatched-network-context');
        }
        if ($fact->terminalPolicy !== $policy) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'policy-terminal-mismatch');
        }
    }

    /**
     * @param array<string, LineageFact> $exports
     * @param array<string, string> $rootIn
     * @param array<string, string> $rootParams
     */
    public static function verifyPublicAddressExport(
        #[\SensitiveParameter]
        array $exports,
        array $rootIn,
        array $rootParams,
        string $policy,
    ): void {
        $fact = $exports['result'];
        if ($fact->networkOrigins !== [$rootParams['network']]) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'mismatched-network-context');
        }
        if (($fact->tags['requestOrigin'] ?? null) !== $rootIn['request']) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'mismatched-request-context');
        }
        if ($fact->terminalPolicy !== $policy) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'policy-terminal-mismatch');
        }
    }
}
