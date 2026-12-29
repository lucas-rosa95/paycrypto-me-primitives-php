<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * @internal
 */
final readonly class CoreDetacher
{
    /**
     * Deeply detaches PHP reference aliases on arrays and scalar leaves.
     * Rejects resources and closures to keep pure data records immutable.
     * Always produces an owned deep copy (cycle- and depth-guarded).
     */
    public static function detachDataDeep(#[\SensitiveParameter] mixed $value): mixed
    {
        $active = [];

        return self::detachDataDeepNode($value, $active, 0);
    }

    /**
     * @param array<string, true> $active
     */
    private static function detachDataDeepNode(
        #[\SensitiveParameter]
        mixed $value,
        array &$active,
        int $depth,
    ): mixed {
        if (is_array($value)) {
            if ($depth > 256) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'nesting-too-deep');
            }
            $copy = [];
            foreach ($value as $k => $v) {
                $ref = \ReflectionReference::fromArrayElement($value, $k);
                $rid = null;
                if ($ref !== null) {
                    $rid = $ref->getId();
                    if (isset($active[$rid])) {
                        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'cyclic-data');
                    }
                    $active[$rid] = true;
                }
                $copy[$k] = self::detachDataDeepNode($v, $active, $depth + 1);
                if ($rid !== null) {
                    unset($active[$rid]);
                }
            }

            return $copy;
        }
        if (is_string($value)) {
            return '' . $value;
        }
        if (is_int($value) || is_float($value) || is_bool($value) || $value === null) {
            return $value;
        }

        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'non-data-value');
    }

    /**
     * Reference-aware immutable detachment: returns the input unchanged when no PHP `&`
     * reference exists anywhere in the subtree (preserving immutable PHP constant arrays and
     * interning), copying only aliased paths. Cycle- and depth-guarded.
     *
     * @template T
     * @param T $value
     * @return T
     */
    public static function detachIfAliased(#[\SensitiveParameter] mixed $value): mixed
    {
        $active = [];
        $copied = false;
        /** @var T $detached */
        $detached = self::detachIfAliasedNode($value, $active, 0, $copied);

        return $detached;
    }

    /**
     * @param array<string, true> $active
     */
    private static function detachIfAliasedNode(
        #[\SensitiveParameter]
        mixed $value,
        array &$active,
        int $depth,
        bool &$copied,
    ): mixed {
        if (!is_array($value)) {
            if (is_string($value) || is_int($value) || is_float($value) || is_bool($value) || $value === null) {
                $copied = false;

                return $value;
            }

            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'non-data-value');
        }
        if ($depth > 256) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'nesting-too-deep');
        }
        $started = false;
        $out = [];
        foreach ($value as $k => $v) {
            $ref = \ReflectionReference::fromArrayElement($value, $k);
            $childCopied = false;
            if (is_array($v)) {
                if ($ref !== null) {
                    $rid = $ref->getId();
                    if (isset($active[$rid])) {
                        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'cyclic-data');
                    }
                    $active[$rid] = true;
                    $clean = self::detachIfAliasedNode($v, $active, $depth + 1, $childCopied);
                    unset($active[$rid]);
                    $elemCopied = true;
                } else {
                    $clean = self::detachIfAliasedNode($v, $active, $depth + 1, $childCopied);
                    $elemCopied = $childCopied;
                }
            } elseif (is_string($v) || is_int($v) || is_float($v) || is_bool($v) || $v === null) {
                $clean = $v;
                $elemCopied = $ref !== null;
            } else {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'non-data-value');
            }
            if (!$started && $elemCopied) {
                $out = [];
                foreach ($value as $ek => $ev) {
                    if ($ek === $k) {
                        break;
                    }
                    $out[$ek] = $ev;
                }
                $started = true;
            }
            if ($started) {
                $out[$k] = $clean;
            }
        }
        if ($started) {
            $copied = true;

            return $out;
        }
        $copied = false;

        return $value;
    }
}
