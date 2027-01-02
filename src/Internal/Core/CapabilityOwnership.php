<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * @internal
 */
enum CapabilityOwnership: string
{
    case OWNED = 'owned';
    case DELEGATED = 'delegated';
}
