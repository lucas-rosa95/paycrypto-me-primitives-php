<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * Detached readonly inspection DTO for an assembled protocol.
 *
 * @internal
 */
final readonly class AssemblyInspectionView
{
    /** @var list<string> */
    public array $supportedRoutes;
    /** @var array<string, string> */
    public array $providerBindings;
    /** @var array<string, RouteInspectionView> */
    public array $routes;

    /**
     * @param array<mixed> $supportedRoutes
     * @param array<string, string> $providerBindings
     * @param array<mixed> $routes
     */
    public function __construct(
        public string $protocolId,
        public string $revisionId,
        public string $maxSecurityTier,
        public string $catalogueDigest,
        public ?string $preludeLabel,
        #[\SensitiveParameter]
        array $supportedRoutes,
        #[\SensitiveParameter]
        array $providerBindings,
        #[\SensitiveParameter]
        array $routes,
    ) {
        if (!array_is_list($supportedRoutes)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-supported-routes');
        }
        $cleanSupported = [];
        foreach ($supportedRoutes as $rk) {
            if (!is_string($rk) || $rk === '') {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-supported-routes');
            }
            $cleanSupported[] = $rk;
        }
        $this->supportedRoutes = $cleanSupported;
        $this->providerBindings = CoreDetacher::detachIfAliased($providerBindings);
        $routeMap = [];
        foreach ($routes as $rk => $routeView) {
            if (!is_string($rk) || $rk === '' || !$routeView instanceof RouteInspectionView) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-route-inspection-view');
            }
            $routeMap[$rk] = $routeView;
        }
        $this->routes = $routeMap;
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}
