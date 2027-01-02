<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Inspection;

enum PortOriginKind: string
{
    case INPUT = 'input';
    case PARAMETER = 'parameter';
    case STEP_OUTPUT = 'output';
    case FIELD_PROJECTION = 'field';
}
