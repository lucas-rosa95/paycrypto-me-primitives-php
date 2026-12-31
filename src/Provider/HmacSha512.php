<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Provider;

interface HmacSha512
{
    public function mac(
        #[\SensitiveParameter]
        mixed $key,
        #[\SensitiveParameter]
        mixed $data,
    ): string;
}
