<?php
declare(strict_types=1);

// Literal laboratory inputs for the selected associative spelling.
return [
    [
        'id' => 'hash160', 'contract' => 'hash160',
        'steps' => [
            [
                'id' => 'sha', 'capability' => 'sha256',
                'inputs' => [
                    ['bytes' => ['input' => 'bytes']],
                ],
            ],
            [
                'id' => 'ripe', 'capability' => 'ripemd160',
                'inputs' => [
                    ['bytes' => ['step' => 'sha', 'output' => 'digest']],
                ],
            ],
        ],
        'outputs' => [
            ['digest' => ['step' => 'ripe', 'output' => 'digest']],
        ],
    ],
    [
        'id' => 'public-address', 'contract' => 'public-address',
        'steps' => [
            [
                'id' => 'admit', 'capability' => 'extended-public-key-admission',
                'inputs' => [
                    ['request' => ['input' => 'request']],
                ],
            ],
            [
                'id' => 'depth', 'capability' => 'remaining-depth',
                'inputs' => [
                    ['node' => ['step' => 'admit', 'output' => 'node']],
                    ['request' => ['input' => 'request']],
                ],
            ],
            [
                'id' => 'derive', 'capability' => 'ckd-public-path',
                'inputs' => [
                    ['parent' => ['step' => 'admit', 'output' => 'node']],
                    ['path' => ['step' => 'depth', 'output' => 'path']],
                ],
            ],
            [
                'id' => 'keyhash', 'composition' => 'hash160',
                'inputs' => [
                    ['bytes' => ['from' => ['step' => 'derive', 'output' => 'node'], 'field' => 'publicKey']],
                ],
            ],
            [
                'id' => 'encode', 'intent' => 'key-hash-address',
                'inputs' => [
                    ['keyHash' => ['step' => 'keyhash', 'output' => 'digest']],
                ],
                'parameters' => [
                    ['network' => ['parameter' => 'network']],
                ],
            ],
            [
                'id' => 'result', 'capability' => 'public-address-result',
                'inputs' => [
                    ['request' => ['input' => 'request']],
                    ['address' => ['step' => 'encode', 'output' => 'address']],
                ],
            ],
        ],
        'outputs' => [
            ['result' => ['step' => 'result', 'output' => 'result']],
        ],
    ],
    [
        'id' => 'p2pkh-address', 'contract' => 'key-hash-address',
        'steps' => [
            [
                'id' => 'payload', 'capability' => 'p2pkh-payload',
                'inputs' => [
                    ['keyHash' => ['input' => 'keyHash']],
                ],
                'parameters' => [
                    ['version' => ['from' => ['parameter' => 'network'], 'field' => 'p2pkhVersion']],
                ],
            ],
            [
                'id' => 'encode', 'capability' => 'base58check-encode',
                'inputs' => [
                    ['payload' => ['step' => 'payload', 'output' => 'payload']],
                ],
            ],
        ],
        'outputs' => [
            ['address' => ['step' => 'encode', 'output' => 'address']],
        ],
    ],
    [
        'id' => 'nested-witness-address', 'contract' => 'key-hash-address',
        'steps' => [
            [
                'id' => 'script', 'capability' => 'witness-v0-keyhash-script',
                'inputs' => [
                    ['keyHash' => ['input' => 'keyHash']],
                ],
            ],
            [
                'id' => 'scripthash', 'composition' => 'hash160',
                'inputs' => [
                    ['bytes' => ['step' => 'script', 'output' => 'script']],
                ],
            ],
            [
                'id' => 'payload', 'capability' => 'p2sh-payload',
                'inputs' => [
                    ['scriptHash' => ['step' => 'scripthash', 'output' => 'digest']],
                ],
                'parameters' => [
                    ['version' => ['from' => ['parameter' => 'network'], 'field' => 'p2shVersion']],
                ],
            ],
            [
                'id' => 'encode', 'capability' => 'base58check-encode',
                'inputs' => [
                    ['payload' => ['step' => 'payload', 'output' => 'payload']],
                ],
            ],
        ],
        'outputs' => [
            ['address' => ['step' => 'encode', 'output' => 'address']],
        ],
    ],
    [
        'id' => 'native-witness-address', 'contract' => 'key-hash-address',
        'steps' => [
            [
                'id' => 'encode', 'capability' => 'segwit-v0-keyhash-encode',
                'inputs' => [
                    ['program' => ['input' => 'keyHash']],
                ],
                'parameters' => [
                    ['hrp' => ['from' => ['parameter' => 'network'], 'field' => 'segwitHrp']],
                ],
            ],
        ],
        'outputs' => [
            ['address' => ['step' => 'encode', 'output' => 'address']],
        ],
    ],
    [
        'id' => 'finish', 'contract' => 'make-result',
        'steps' => [
            [
                'id' => 'end', 'intent' => 'make-result',
                'inputs' => [
                    ['address' => ['input' => 'address']],
                ],
            ],
        ],
        'outputs' => [
            ['result' => ['step' => 'end', 'output' => 'result']],
        ],
    ],
    [
        'id' => 'result-a', 'contract' => 'make-result',
        'steps' => [
            [
                'id' => 'emit', 'capability' => 'make-result',
                'inputs' => [
                    ['address' => ['input' => 'address']],
                ],
            ],
        ],
        'outputs' => [
            ['result' => ['step' => 'emit', 'output' => 'result']],
        ],
    ],
    [
        'id' => 'result-b', 'contract' => 'make-result',
        'steps' => [
            [
                'id' => 'emit', 'capability' => 'second-result-fixture',
                'inputs' => [
                    ['address' => ['input' => 'address']],
                ],
            ],
        ],
        'outputs' => [
            ['result' => ['step' => 'emit', 'output' => 'result']],
        ],
    ],
    [
        'id' => 'pair', 'contract' => 'two-results',
        'steps' => [
            [
                'id' => 'left', 'composition' => 'finish',
                'inputs' => [
                    ['address' => ['input' => 'address']],
                ],
            ],
            [
                'id' => 'right', 'composition' => 'finish',
                'inputs' => [
                    ['address' => ['input' => 'address']],
                ],
            ],
        ],
        'outputs' => [
            ['first' => ['step' => 'left', 'output' => 'result']],
            ['second' => ['step' => 'right', 'output' => 'result']],
        ],
    ],
];
