<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * @internal
 */
final readonly class DirectFrameExecutor
{
    /**
     * @param array<string, RuntimeCapability> $capabilities
     * @param array<string, mixed> $rootInputs
     * @param array<string, mixed> $rootParams
     * @param array<string, ProtocolNetworkDefinition> $allNetworks
     * @param array<string, mixed> $contextMeta
     * @return array<string, mixed>
     */
    public static function execute(
        BoundRoute $route,
        array $capabilities,
        #[\SensitiveParameter]
        array $rootInputs,
        #[\SensitiveParameter]
        array $rootParams,
        #[\SensitiveParameter]
        GenericProviderWiring $wiring,
        array $allNetworks,
        #[\SensitiveParameter]
        array $contextMeta = [],
    ): array {
        if ($route->nodes === []) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'empty-bound-route');
        }

        $ctx = new RouteRuntimeContext($route->network, $route->policy, $allNetworks, $contextMeta);
        /** @var array<string, array<string, mixed>> $frame */
        $frame = [];

        foreach ($route->nodes as $node) {
            $capId = $node[1];
            $cap = $capabilities[$capId]
                ?? throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'missing-capability');

            $resolvedIn = [];
            $inIdx = 0;
            foreach ($cap->inputPorts as $port) {
                $resolvedIn[$port] = self::readOrigin($node[2][$inIdx], $frame, $rootInputs, $rootParams);
                ++$inIdx;
            }
            $resolvedParams = [];
            $paramIdx = 0;
            foreach ($cap->paramPorts as $port) {
                $resolvedParams[$port] = self::readOrigin($node[3][$paramIdx], $frame, $rootInputs, $rootParams);
                ++$paramIdx;
            }

            try {
                $handler = $cap->handler;
                $rawOut = $handler($resolvedIn, $resolvedParams, $wiring, $ctx);
            } catch (CoreException $e) {
                if ($e->reason === CoreFailureReason::INVALID_DEFINITION) {
                    throw new CoreException(
                        $cap->ownership === 'delegated'
                            ? CoreFailureReason::PROVIDER_FAILURE
                            : CoreFailureReason::INTERNAL_FAILURE,
                    );
                }

                throw new CoreException($e->reason, $e->detailCode);
            } catch (\Throwable) {
                throw new CoreException(
                    $cap->ownership === 'delegated' ? CoreFailureReason::PROVIDER_FAILURE : CoreFailureReason::INTERNAL_FAILURE,
                );
            }

            if (!is_array($rawOut)) {
                throw new CoreException(CoreFailureReason::PROVIDER_FAILURE, 'invalid-step-output-map');
            }

            $validator = $cap->outputValidator;
            $stepFrame = [];
            foreach ($cap->outputPorts as $outPort) {
                if (!array_key_exists($outPort, $rawOut)) {
                    throw new CoreException(CoreFailureReason::PROVIDER_FAILURE, 'missing-step-output-port');
                }
                try {
                    $stepFrame[$outPort] = $validator($outPort, $rawOut[$outPort]);
                } catch (CoreException $e) {
                    if ($e->reason === CoreFailureReason::INVALID_DEFINITION) {
                        throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
                    }

                    throw new CoreException($e->reason, $e->detailCode);
                } catch (\Throwable) {
                    throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
                }
            }
            $frame[$node[0]] = $stepFrame;
        }

        $exported = [];
        foreach ($route->outputs as $port => $origin) {
            $exported[$port] = self::readOrigin($origin, $frame, $rootInputs, $rootParams);
        }

        return $exported;
    }

    /**
     * @param string $origin Encoded origin tuple
     * @param array<string, array<string, mixed>> $frame
     * @param array<string, mixed> $rootInputs
     * @param array<string, mixed> $rootParams
     */
    private static function readOrigin(
        string $origin,
        #[\SensitiveParameter]
        array $frame,
        #[\SensitiveParameter]
        array $rootInputs,
        #[\SensitiveParameter]
        array $rootParams,
    ): mixed {
        if ($origin === '') {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'unknown-origin-tag');
        }
        $tag = $origin[0];
        if ($tag === 'o') {
            $last = strrpos($origin, "\0");
            if ($last === false) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'uninitialized-frame-slot');
            }
            $key = substr($origin, 1, $last - 1);
            $port = substr($origin, $last + 1);
            if (!isset($frame[$key]) || !array_key_exists($port, $frame[$key])) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'uninitialized-frame-slot');
            }

            return $frame[$key][$port];
        }
        if ($tag === 'i') {
            $port = substr($origin, 1);
            if (!array_key_exists($port, $rootInputs)) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'missing-root-input');
            }

            return $rootInputs[$port];
        }
        if ($tag === 'p') {
            $port = substr($origin, 1);
            if (!array_key_exists($port, $rootParams)) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'missing-root-param');
            }

            return $rootParams[$port];
        }
        if ($tag === 'f') {
            $last = strrpos($origin, "\0");
            if ($last === false) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'unknown-origin-tag');
            }
            $base = self::readOrigin(substr($origin, 1, $last - 1), $frame, $rootInputs, $rootParams);
            if (!$base instanceof FieldProjectable) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'non-projectable-value');
            }

            return $base->projectField(substr($origin, $last + 1));
        }

        throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'unknown-origin-tag');
    }
}
