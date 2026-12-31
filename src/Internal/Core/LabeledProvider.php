<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * @internal
 */
interface LabeledProvider
{
    public function providerLabel(): string;
}
