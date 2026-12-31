<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Tests\Support;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Provider\Sha256;

final class SecretLabelSha256 implements Sha256
{
    public string $label = 'secret-label';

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
