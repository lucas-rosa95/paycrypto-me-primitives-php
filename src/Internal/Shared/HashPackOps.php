<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Shared;

use PayCryptoMe\Primitives\Internal\Core\CoreException;
use PayCryptoMe\Primitives\Internal\Core\CoreFailureReason;
use PayCryptoMe\Primitives\Internal\Core\CoreGuards;
use PayCryptoMe\Primitives\Internal\Core\GenericProviderWiring;
use PayCryptoMe\Primitives\Internal\Core\LineageFact;
use PayCryptoMe\Primitives\Internal\Core\ProviderBoundary;
use PayCryptoMe\Primitives\Internal\Core\ProviderBoundaryKind;
use PayCryptoMe\Primitives\Internal\Core\RouteRuntimeContext;
use PayCryptoMe\Primitives\Internal\Core\SecurityTier;
use PayCryptoMe\Primitives\Provider\Ripemd160;
use PayCryptoMe\Primitives\Provider\Sha256;

/**
 * @internal
 */
final class HashPackOps
{
    private function __construct() {}

    /**
     * @param array<string, mixed> $in
     * @param array<string, mixed> $params
     * @return array{digest: string}
     */
    public static function sha256(
        #[\SensitiveParameter]
        array $in,
        #[\SensitiveParameter]
        array $params,
        #[\SensitiveParameter]
        GenericProviderWiring $wiring,
        #[\SensitiveParameter]
        RouteRuntimeContext $ctx,
    ): array {
        $bytes = $in['bytes'] ?? null;
        if (!is_string($bytes) || $params !== [] || $ctx->policy === '') {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
        }
        $sha = $wiring->get(ProviderContractId::SHA256->value);
        if (!$sha instanceof Sha256) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'invalid-provider-contract');
        }

        return [
            'digest' => ProviderBoundary::call(
                ProviderBoundaryKind::INTERNAL_STAGE,
                static fn(): string => $sha->hash($bytes),
            ),
        ];
    }

    /**
     * @param array<string, mixed> $in
     * @param array<string, mixed> $params
     * @return array{digest: string}
     */
    public static function ripemd160(
        #[\SensitiveParameter]
        array $in,
        #[\SensitiveParameter]
        array $params,
        #[\SensitiveParameter]
        GenericProviderWiring $wiring,
        #[\SensitiveParameter]
        RouteRuntimeContext $ctx,
    ): array {
        $bytes = $in['bytes'] ?? null;
        if (!is_string($bytes) || $params !== [] || $ctx->policy === '') {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
        }
        $ripe = $wiring->get(ProviderContractId::RIPEMD160->value);
        if (!$ripe instanceof Ripemd160) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'invalid-provider-contract');
        }

        return [
            'digest' => ProviderBoundary::call(
                ProviderBoundaryKind::INTERNAL_STAGE,
                static fn(): string => $ripe->hash($bytes),
            ),
        ];
    }

    /**
     * @param array<string, LineageFact> $inFacts
     * @param array<string, LineageFact> $paramFacts
     * @return array<string, LineageFact>
     */
    public static function linSha256(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
    {
        if ($policy === '') {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'empty-policy');
        }

        return [
            'digest' => new LineageFact(
                type: 'sha256-digest',
                originId: 'out:' . $nodeKey . ':digest',
                sourceOrigins: CoreGuards::mergeSourceOrigins($inFacts, $paramFacts),
                networkOrigins: CoreGuards::mergeNetworkOrigins($inFacts, $paramFacts),
                sensitivity: SecurityTier::PUBLIC_ONLY,
                subjectType: $inFacts['bytes']->type,
                tags: ['subjectOrigin' => $inFacts['bytes']->originId] + $inFacts['bytes']->tags,
            ),
        ];
    }

    /**
     * @param array<string, LineageFact> $inFacts
     * @param array<string, LineageFact> $paramFacts
     * @return array<string, LineageFact>
     */
    public static function linRipemd160(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
    {
        $inFact = $inFacts['bytes'];
        if ($policy === '' || $inFact->type !== 'sha256-digest') {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-hash160-lineage');
        }

        return [
            'digest' => new LineageFact(
                type: 'hash160-digest',
                originId: 'out:' . $nodeKey . ':digest',
                sourceOrigins: CoreGuards::mergeSourceOrigins($inFacts, $paramFacts),
                networkOrigins: CoreGuards::mergeNetworkOrigins($inFacts, $paramFacts),
                sensitivity: SecurityTier::PUBLIC_ONLY,
                subjectType: $inFact->subjectType,
                tags: $inFact->tags,
            ),
        ];
    }
}
