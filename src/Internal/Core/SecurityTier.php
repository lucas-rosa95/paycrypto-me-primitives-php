<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * @internal
 */
enum SecurityTier: int
{
    case PUBLIC_ONLY = 0;

    public function exceeds(self $other): bool
    {
        // PUBLIC_ONLY is the sole case in src/ (Guardrail #2).
        return false;
    }

    public static function max(self $a, self $b): self
    {
        return $a;
    }
}
