<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * Sealed Protocol Assembly (memory-disciplined setup, zero backdoors).
 *
 * @internal
 */
final readonly class ProtocolAssembly
{
    public string $protocolId;
    public string $revisionId;
    public SecurityTier $maxSecurityTier;
    public string $catalogueDigest;
    /** @var list<string> */
    private array $routeKeys;

    /**
     * @param array<string, ProtocolNetworkDefinition> $networksById
     * @param array<string, RuntimeCapability> $capabilities
     * @param array<string, BoundRoute> $routes
     */
    private function __construct(
        string $protocolId,
        string $revisionId,
        SecurityTier $maxSecurityTier,
        string $catalogueDigest,
        private ?string $preludeLabel,
        private array $networksById,
        private array $capabilities,
        private array $routes,
        private GenericProviderWiring $wiring,
    ) {
        $this->protocolId = $protocolId;
        $this->revisionId = $revisionId;
        $this->maxSecurityTier = $maxSecurityTier;
        $this->catalogueDigest = $catalogueDigest;
        $this->routeKeys = array_keys($routes);
    }

    public static function fromPack(
        ProtocolPack $pack,
        GenericProviderWiring $wiring,
        ?AssemblyLimits $limits = null,
    ): self {
        $effectiveLimits = $limits ?? AssemblyLimits::defaultLimits();
        $wiring->assertExactContracts($pack->requiredProviderContracts);

        if ($pack->routeSpecs === []) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'routes-not-nonempty-list');
        }

        $catalogue = VerifiedFlowCatalogue::fromPack($pack, $effectiveLimits);

        $boundRoutes = [];
        $verifiedSubCache = [];
        $verifiedTemplateCache = [];
        $totalNodesBudget = 0;
        $usedCaps = [];

        foreach ($pack->routeSpecs as $spec) {
            $routeKey = $spec->routeKey();
            if (isset($boundRoutes[$routeKey])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'duplicate-route');
            }
            $bound = BoundRoute::fromVerifiedCatalogue(
                $catalogue,
                $spec,
                $wiring,
                $effectiveLimits,
                $totalNodesBudget,
                $verifiedSubCache,
                $verifiedTemplateCache,
            );
            foreach ($bound->nodes as $node) {
                $usedCaps[$node[1]] = true;
            }
            $boundRoutes[$routeKey] = $bound;
        }

        // Retain ONLY lean runtime capability entries (dropping setup-only port maps & lineageTransfer).
        $runtimeCaps = [];
        foreach ($usedCaps as $capId => $_) {
            $runtimeCaps[$capId] = $pack->capabilities[$capId]->toRuntimeCapability();
        }

        $protocolId = $pack->protocolId;
        $revisionId = $pack->revisionId;
        $maxSecurityTier = $pack->maxSecurityTier;
        $preludeLabel = $pack->preludeLabel;
        $catalogueDigest = $catalogue->catalogueDigest;
        $networksById = $catalogue->networksById;

        // Release ALL setup-only structures before finalizing assembly.
        unset($catalogue, $verifiedSubCache, $verifiedTemplateCache, $usedCaps);

        return new self(
            $protocolId,
            $revisionId,
            $maxSecurityTier,
            $catalogueDigest,
            $preludeLabel,
            $networksById,
            $runtimeCaps,
            $boundRoutes,
            $wiring,
        );
    }

    public function boundNetwork(string $identifier): ProtocolNetworkDefinition
    {
        return $this->networksById[$identifier]
            ?? throw new CoreException(CoreFailureReason::UNSUPPORTED_INTENT, 'unsupported-network');
    }

    /**
     * Internal execution boundary (F3-safe).
     * Requires ProtocolNetworkDefinition (checked for exact semantic equivalence).
     */
    public function execute(
        ProtocolNetworkDefinition $network,
        string $policy,
        #[\SensitiveParameter]
        mixed $request,
    ): mixed {
        $boundNet = $this->networksById[$network->identifier]
            ?? throw new CoreException(CoreFailureReason::UNSUPPORTED_INTENT, 'unsupported-network');
        if ($boundNet !== $network && !$boundNet->semanticallyEquals($network)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'conflicting-network-definition');
        }
        $netId = $boundNet->identifier;

        if ($policy === '') {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-policy');
        }

        $routeKey = $netId . '/' . $policy;
        $route = $this->routes[$routeKey]
            ?? throw new CoreException(CoreFailureReason::UNSUPPORTED_INTENT, 'unsupported-route');

        $contextMeta = [];
        if ($route->entryAdapter !== null) {
            try {
                $entryAdapter = $route->entryAdapter;
                $adapted = $entryAdapter($boundNet, $policy, $request, $this->networksById);
            } catch (CoreException $e) {
                if ($e->reason === CoreFailureReason::INVALID_DEFINITION) {
                    throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
                }

                throw new CoreException($e->reason, $e->detailCode);
            } catch (\Throwable) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
            }
            if (!is_array($adapted) || !isset($adapted['rootInputs']) || !is_array($adapted['rootInputs'])) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'invalid-entry-adapter-output');
            }
            /** @var array<string, mixed> $rootInputs */
            $rootInputs = $adapted['rootInputs'];
            if (isset($adapted['rootParams']) && is_array($adapted['rootParams'])) {
                /** @var array<string, mixed> $rootParams */
                $rootParams = $adapted['rootParams'];
            } else {
                $rootParams = ['network' => $boundNet];
            }
            if (isset($adapted['contextMeta']) && is_array($adapted['contextMeta'])) {
                /** @var array<string, mixed> $contextMeta */
                $contextMeta = $adapted['contextMeta'];
            }
        } else {
            if (!is_array($request)) {
                throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'request-not-array');
            }
            /** @var array<string, mixed> $rootInputs */
            $rootInputs = $request;
            $rootParams = ['network' => $boundNet];
        }

        $exports = DirectFrameExecutor::execute(
            $route,
            $this->capabilities,
            $rootInputs,
            $rootParams,
            $this->wiring,
            $this->networksById,
            $contextMeta,
        );

        if ($route->resultAdapter !== null) {
            try {
                $resultAdapter = $route->resultAdapter;

                return $resultAdapter($exports, $boundNet, $policy, $contextMeta);
            } catch (CoreException $e) {
                if ($e->reason === CoreFailureReason::INVALID_DEFINITION) {
                    throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
                }

                throw new CoreException($e->reason, $e->detailCode);
            } catch (\Throwable) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
            }
        }

        return $exports;
    }

    /** @return list<string> Detached list of supported route keys */
    public function supportedRoutes(): array
    {
        $out = [];
        foreach ($this->routeKeys as $k) {
            $out[] = $k;
        }

        return $out;
    }

    /** Single-source-of-truth detached readonly inspection DTO for the whole assembly. */
    public function inspect(): AssemblyInspectionView
    {
        $providerBindings = $this->wiring->contractLabels();
        $routeViews = [];
        foreach ($this->routes as $routeKey => $route) {
            $routeViews[$routeKey] = $this->buildRouteView($route, $providerBindings);
        }

        return new AssemblyInspectionView(
            $this->protocolId,
            $this->revisionId,
            $this->maxSecurityTier->name,
            $this->catalogueDigest,
            $this->preludeLabel,
            $this->supportedRoutes(),
            $providerBindings,
            $routeViews,
        );
    }

    /** Single-source-of-truth detached readonly inspection DTO for a single route (F3-safe). */
    public function inspectRoute(mixed $routeKey): RouteInspectionView
    {
        if (!is_string($routeKey) || $routeKey === '') {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-route-key');
        }
        $route = $this->routes[$routeKey]
            ?? throw new CoreException(CoreFailureReason::UNSUPPORTED_INTENT, 'unsupported-route');

        return $this->buildRouteView($route, $this->wiring->contractLabels());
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

    // ---------------------------------------------------------------------
    // Private Inspection Helpers
    // ---------------------------------------------------------------------

    /** @param array<string, string> $providerBindings */
    private function buildRouteView(BoundRoute $route, array $providerBindings): RouteInspectionView
    {
        $steps = [];
        foreach ($route->nodes as $node) {
            $cap = $this->capabilities[$node[1]];
            $stepLabels = [];
            foreach ($cap->providerContracts as $contractName) {
                $stepLabels[$contractName] = $providerBindings[$contractName] ?? 'unbound';
            }
            $inView = [];
            $inIdx = 0;
            foreach ($cap->inputPorts as $port) {
                $inView[$port] = self::describeOrigin($node[2][$inIdx]);
                ++$inIdx;
            }
            $paramView = [];
            $paramIdx = 0;
            foreach ($cap->paramPorts as $port) {
                $paramView[$port] = self::describeOrigin($node[3][$paramIdx]);
                ++$paramIdx;
            }
            $outPorts = [];
            foreach ($cap->outputPorts as $outPort) {
                $outPorts[] = $outPort;
            }
            $atCopy = explode("\0", $node[0]);
            $contractsCopy = [];
            foreach ($cap->providerContracts as $c) {
                $contractsCopy[] = $c;
            }
            $steps[] = new StepInspectionView(
                $atCopy,
                $cap->id,
                $cap->ownership,
                $cap->securityTierName,
                $contractsCopy,
                $stepLabels,
                $inView,
                $paramView,
                $outPorts,
            );
        }

        $outView = [];
        foreach ($route->outputs as $port => $origin) {
            $outView[$port] = self::describeOrigin($origin);
        }

        return new RouteInspectionView(
            $route->routeKey,
            $route->network->identifier,
            $route->policy,
            $route->bodyContract,
            $route->rootFlow,
            count($steps),
            $steps,
            $outView,
        );
    }

    /** @return array<string, mixed> */
    private static function describeOrigin(string $origin): array
    {
        if ($origin === '') {
            return ['kind' => 'unknown'];
        }
        $tag = $origin[0];
        if ($tag === 'i') {
            return ['kind' => 'input', 'port' => substr($origin, 1)];
        }
        if ($tag === 'p') {
            return ['kind' => 'parameter', 'port' => substr($origin, 1)];
        }
        if ($tag === 'o') {
            $last = strrpos($origin, "\0");
            if ($last === false) {
                return ['kind' => 'unknown'];
            }

            return [
                'kind' => 'output',
                'at' => explode("\0", substr($origin, 1, $last - 1)),
                'port' => substr($origin, $last + 1),
            ];
        }
        if ($tag === 'f') {
            $last = strrpos($origin, "\0");
            if ($last === false) {
                return ['kind' => 'unknown'];
            }

            return [
                'kind' => 'field',
                'from' => self::describeOrigin(substr($origin, 1, $last - 1)),
                'field' => substr($origin, $last + 1),
            ];
        }

        return ['kind' => 'unknown'];
    }
}
