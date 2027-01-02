<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Tests\Support;

use PayCryptoMe\Primitives\Provider\HmacSha512;

final class SpyHmacSha512 implements HmacSha512
{
    public int $calls = 0;

    /** @var list<array{key: string, data: string}> */
    public array $callsLog = [];

    /**
     * @param ?\Closure(string, string, int): string $handler
     */
    public function __construct(
        private readonly ?\Closure $handler = null,
    ) {}

    public function mac(
        #[\SensitiveParameter]
        string $key,
        #[\SensitiveParameter]
        string $data,
    ): string {
        ++$this->calls;
        $this->callsLog[] = ['key' => $key, 'data' => $data];

        if ($this->handler !== null) {
            return ($this->handler)($key, $data, $this->calls);
        }

        return hash_hmac('sha512', $data, $key, true);
    }
}
