<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * @internal
 */
enum CoreFailureReason: string
{
    case MALFORMED_INPUT = 'malformed_input';
    case UNSUPPORTED_INTENT = 'unsupported_intent';
    case UNSUPPORTED_VERSION = 'unsupported_version';
    case INCOMPATIBLE_INTENT = 'incompatible_intent';
    case INVALID_DEFINITION = 'invalid_definition';
    case DERIVATION_REJECTED = 'derivation_rejected';
    case BOUNDS_EXCEEDED = 'bounds_exceeded';
    case ENVIRONMENT_FAILURE = 'environment_failure';
    case PROVIDER_FAILURE = 'provider_failure';
    case INTERNAL_FAILURE = 'internal_failure';
}
