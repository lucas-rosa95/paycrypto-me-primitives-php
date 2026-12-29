<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * @internal
 */
interface FieldProjectable
{
    public function projectField(string $field): mixed;
}
