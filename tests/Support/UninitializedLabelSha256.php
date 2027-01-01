<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Tests\Support;

use PayCryptoMe\Primitives\Provider\Sha256;

final class UninitializedLabelSha256 implements Sha256
{
    public string $label = '';

    public function __construct()
    {
        unset($this->label);
    }

    public function hash(
        #[\SensitiveParameter]
        string $bytes,
    ): string {
        return hash('sha256', $bytes, true);
    }
}
