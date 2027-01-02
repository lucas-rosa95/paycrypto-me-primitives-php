<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Inspection;

enum StepOwnership: string
{
    case OWNED = 'owned';
    case DELEGATED = 'delegated';
}
