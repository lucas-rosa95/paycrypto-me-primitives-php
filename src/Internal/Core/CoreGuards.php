<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * @internal
 */
final readonly class CoreGuards
{
    /**
     * Validates either a \Closure or an immutable static method callable [class-string, methodName].
     * Static method callables avoid per-instance closure allocations while staying strictly stateless.
     * Returns the original (immutable/COW) callable array when unaliased; copies only when it holds
     * PHP references so caller mutation cannot reach stored callables.
     *
     * @return \Closure|(array{0: class-string, 1: string}&callable)
     */
    public static function validateCallable(mixed $fn, string $detail = 'invalid-callable'): \Closure|array
    {
        if ($fn instanceof \Closure) {
            return $fn;
        }
        if (is_array($fn)
            && count($fn) === 2
            && array_is_list($fn)
            && is_string($fn[0]) && $fn[0] !== ''
            && is_string($fn[1]) && $fn[1] !== ''
            && class_exists($fn[0])
            && is_callable($fn)
        ) {
            $rm = new \ReflectionMethod($fn[0], $fn[1]);
            if ($rm->isPublic() && $rm->isStatic()) {
                /** @var array{0: class-string, 1: string}&callable $clean */
                $clean = CoreDetacher::detachIfAliased($fn);

                return $clean;
            }
        }

        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, $detail);
    }

    public static function providerLabel(object $provider): string
    {
        if (property_exists($provider, 'label')) {
            $rp = new \ReflectionProperty($provider, 'label');
            if ($rp->isPublic()) {
                $val = $rp->getValue($provider);
                if (is_string($val) && $val !== '') {
                    return $val;
                }
            }
        }

        return $provider::class;
    }

    /**
     * Validates an already-canonical port => list<semanticType> map of true flags without rebuilding it.
     * Returns the original map (still to be reference-detached by caller) or null when legacy normalization is required.
     *
     * @param array<mixed> $map
     * @return ?array<string, array<string, true>>
     */
    public static function canonicalAllowedTypeMap(array $map): ?array
    {
        foreach ($map as $allowed) {
            if (!is_array($allowed) || $allowed === []) {
                return null;
            }
            foreach ($allowed as $type => $flag) {
                if ($flag !== true || !is_string($type)) {
                    return null;
                }
            }
        }
        foreach ($map as $port => $allowed) {
            CoreIdentifiers::validateIdentifier($port, 'invalid-port-name');
            /** @var array<string, true> $allowed */
            foreach ($allowed as $type => $flag) {
                CoreIdentifiers::validateIdentifier($type, 'invalid-semantic-type');
            }
        }
        /** @var array<string, array<string, true>> $map */
        return $map;
    }

    /**
     * @param array<string, LineageFact> $inFacts
     * @param array<string, LineageFact> $paramFacts
     * @return list<string>
     */
    public static function mergeSourceOrigins(array $inFacts, array $paramFacts = []): array
    {
        $set = [];
        foreach ($inFacts as $fact) {
            $set[$fact->originId] = true;
            foreach ($fact->sourceOrigins as $src) {
                $set[$src] = true;
            }
        }
        foreach ($paramFacts as $fact) {
            foreach ($fact->sourceOrigins as $src) {
                $set[$src] = true;
            }
        }
        $list = array_keys($set);
        sort($list, SORT_STRING);

        return $list;
    }

    /**
     * @param array<string, LineageFact> $inFacts
     * @param array<string, LineageFact> $paramFacts
     * @return list<string>
     */
    public static function mergeNetworkOrigins(array $inFacts, array $paramFacts = []): array
    {
        $set = [];
        foreach ($inFacts as $fact) {
            foreach ($fact->networkOrigins as $net) {
                $set[$net] = true;
            }
        }
        foreach ($paramFacts as $fact) {
            foreach ($fact->networkOrigins as $net) {
                $set[$net] = true;
            }
        }
        $list = array_keys($set);
        sort($list, SORT_STRING);

        return $list;
    }

    /**
     * @param array<string, LineageFact> $inFacts
     * @param array<string, LineageFact> $paramFacts
     */
    public static function maxFactSensitivity(array $inFacts, array $paramFacts = []): SecurityTier
    {
        $max = SecurityTier::PUBLIC_ONLY;
        foreach ($inFacts as $fact) {
            $max = SecurityTier::max($max, $fact->sensitivity);
        }
        foreach ($paramFacts as $fact) {
            $max = SecurityTier::max($max, $fact->sensitivity);
        }

        return $max;
    }
}
