<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * @internal
 */
enum ProviderBoundaryKind: string
{
    case INPUT_ADMITTING = 'input-admitting';
    case INTERNAL_STAGE = 'internal-stage';
}
