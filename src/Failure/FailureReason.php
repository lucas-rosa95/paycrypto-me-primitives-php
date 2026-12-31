<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Failure;

enum FailureReason: string
{
    case MALFORMED_INPUT = 'malformed_input';
    case UNSUPPORTED_INTENT = 'unsupported_intent';
    case UNSUPPORTED_VERSION = 'unsupported_version';
    case INCOMPATIBLE_INTENT = 'incompatible_intent';
    case PATH_BOUNDS = 'path_bounds';
    case INVALID_CHILD = 'invalid_child';
    case INVALID_DEFINITION = 'invalid_definition';
    case ENVIRONMENT_FAILURE = 'environment_failure';
    case PROVIDER_FAILURE = 'provider_failure';
    case INTERNAL_FAILURE = 'internal_failure';
}
