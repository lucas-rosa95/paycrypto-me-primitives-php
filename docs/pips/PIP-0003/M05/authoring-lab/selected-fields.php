<?php
declare(strict_types=1);

namespace M05C2Lab;

function keyedTargetStep(mixed $entry, callable $readLinks): array
{
    $step = mapFields($entry, ['id'], ['capability', 'composition', 'intent', 'inputs', 'parameters']);
    $kind = null;
    foreach (['capability', 'composition', 'intent'] as $candidate) {
        if (array_key_exists($candidate, $step)) {
            demand($kind === null, 'multiple-target-kinds');
            $kind = $candidate;
        }
    }
    demand($kind !== null, 'missing-target-kind');
    return [
        'id' => identifier($step['id']), 'kind' => $kind, 'target' => identifier($step[$kind]),
        'inputs' => $readLinks(array_key_exists('inputs', $step) ? $step['inputs'] : []),
        'parameters' => $readLinks(array_key_exists('parameters', $step) ? $step['parameters'] : []),
    ];
}

function simpleSource(array $ref): array
{
    demand(count($ref) === 1, 'single-source-required');
    $scope = array_key_first($ref);
    demand(in_array($scope, ['input', 'parameter'], true), 'unknown-simple-source');
    $name = identifier($ref[$scope]);
    return [$scope, $name];
}

function outputSource(array $ref): array
{
    $fields = mapFields($ref, ['step', 'output']);
    $port = identifier($fields['output']);
    return ['output', identifier($fields['step']), $port];
}

function keyedLinks(mixed $entries, callable $readSource): array
{
    demand(is_array($entries) && array_is_list($entries), 'binding-list-required');
    return array_map(static function ($entry) use ($readSource): array {
        demand(is_array($entry) && count($entry) === 1, 'one-port-required');
        $port = identifier(array_key_first($entry));
        return ['port' => $port, 'source' => $readSource($entry[$port])];
    }, $entries);
}

function projectionOrigin(array $ref): array
{
    if (array_key_exists('step', $ref) || array_key_exists('output', $ref)) {
        return outputSource($ref);
    }
    return simpleSource($ref);
}

function groupedProjection(array $ref): array
{
    $field = identifier($ref['field'] ?? null);
    demand(count($ref) === 2 && is_array($ref['from'] ?? null), 'projection-shape');
    return ['field', projectionOrigin($ref['from']), $field];
}
