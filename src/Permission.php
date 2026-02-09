<?php

namespace Klsoft\Yii3KeycloakAuthz;

use Attribute;

#[Attribute(Attribute::TARGET_METHOD | Attribute::IS_REPEATABLE)]
final class Permission
{
    /**
     * @param string $resource Keycloak authorization resource name
     * @param array $scopes Keycloak authorization resource scopes
     * @param array $claims Keycloak claims
     */
    public function __construct(
        public readonly string $resource,
        public readonly array  $scopes = [],
        public readonly array  $claims = [])
    {
    }
}
