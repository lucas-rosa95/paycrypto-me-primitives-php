<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Tests\Support;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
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
        mixed $bytes,
    ): string {
        if (!is_string($bytes)) {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }

        return hash('sha256', $bytes, true);
    }
}
