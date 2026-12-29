<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Provider;

interface Base58Check
{
    public function decode(
        #[\SensitiveParameter]
        mixed $text,
    ): string;

    public function encode(
        #[\SensitiveParameter]
        mixed $payload,
    ): string;
}
