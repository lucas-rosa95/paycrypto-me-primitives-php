<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Inspection;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;

final readonly class AssemblyInspectionView implements \Serializable
{
    private const string IDENTIFIER_PATTERN = '/\A[A-Za-z\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}][A-Za-z0-9_\-\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}]*\z/u';
    private const int MAX_IDENTIFIER_BYTES = 64;
    private const string CONTRACT_OR_LABEL_PATTERN = '/\A[\x21-\x7e]{1,255}\z/';

    public string $protocolId;
    public string $revisionId;
    public string $maxSecurityTier;
    public string $catalogueDigest;
    public string $preludeCapability;
    /** @var list<string> */
    public array $supportedRoutes;
    /** @var array<string, string> */
    public array $providerBindings;
    /** @var array<string, RouteInspectionView> */
    public array $routes;

    /**
     * @param array<mixed> $supportedRoutes
     * @param array<mixed> $providerBindings
     * @param array<mixed> $routes
     */
    public function __construct(
        string $protocolId,
        string $revisionId,
        string $maxSecurityTier,
        string $catalogueDigest,
        string $preludeCapability,
        array $supportedRoutes,
        array $providerBindings,
        array $routes,
    ) {
        if (
            !self::isValidIdentifier($protocolId)
            || !self::isValidIdentifier($revisionId)
            || $maxSecurityTier !== 'PUBLIC_ONLY'
            || preg_match('/\A[0-9a-f]{64}\z/', $catalogueDigest) !== 1
            || !self::isValidIdentifier($preludeCapability)
            || $supportedRoutes === []
            || !array_is_list($supportedRoutes)
            || $providerBindings === []
            || count($routes) !== count($supportedRoutes)
        ) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }

        $cleanSupported = [];
        $cleanRoutes = [];
        foreach ($supportedRoutes as $rk) {
            if (!is_string($rk) || $rk === '' || isset($cleanRoutes[$rk])) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
            $routeView = $routes[$rk] ?? null;
            if (!$routeView instanceof RouteInspectionView || $routeView->routeKey !== $rk) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
            $cleanSupported[] = $rk;
            $cleanRoutes[$rk] = $routeView;
        }

        $cleanBindings = [];
        foreach ($providerBindings as $contract => $label) {
            if (
                !is_string($contract)
                || preg_match(self::CONTRACT_OR_LABEL_PATTERN, $contract) !== 1
                || !is_string($label)
                || preg_match(self::CONTRACT_OR_LABEL_PATTERN, $label) !== 1
            ) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
            $cleanBindings[$contract] = $label;
        }

        $this->protocolId = $protocolId;
        $this->revisionId = $revisionId;
        $this->maxSecurityTier = 'PUBLIC_ONLY';
        $this->catalogueDigest = $catalogueDigest;
        $this->preludeCapability = $preludeCapability;
        $this->supportedRoutes = $cleanSupported;
        $this->providerBindings = $cleanBindings;
        $this->routes = $cleanRoutes;
    }

    private static function isValidIdentifier(string $value): bool
    {
        return strlen($value) <= self::MAX_IDENTIFIER_BYTES
            && preg_match(self::IDENTIFIER_PATTERN, $value) === 1;
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \BadMethodCallException('AssemblyInspectionView cannot be serialized.');
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('AssemblyInspectionView cannot be unserialized.');
    }

    public function serialize(): ?string
    {
        throw new \BadMethodCallException('AssemblyInspectionView cannot be serialized.');
    }

    public function unserialize(string $data): void
    {
        throw new \BadMethodCallException('AssemblyInspectionView cannot be unserialized.');
    }
}
