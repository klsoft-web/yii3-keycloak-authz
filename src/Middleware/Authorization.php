<?php

namespace Klsoft\Yii3KeycloakAuthz\Middleware;

use DomainException;
use UnexpectedValueException;
use ReflectionException;
use ReflectionClass;
use stdClass;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Psr\Container\ContainerInterface;
use Yiisoft\Http\Header;
use Yiisoft\Http\Status;
use Klsoft\Yii3KeycloakAuthz\KeycloakRepositoryInterface;
use Klsoft\Yii3KeycloakAuthz\Permission;
use Klsoft\Yii3KeycloakAuthz\JwtDecoderInterface;
use Klsoft\Yii3KeycloakAuthz\JwtDecoder;
use Yiisoft\Router\UrlMatcherInterface;

class Authorization implements MiddlewareInterface
{
    private string $headerName = Header::AUTHORIZATION;
    private string $headerTokenPattern = '/^Bearer\s+(.*?)$/';
    private array $permissions = [];

    public function __construct(
        private KeycloakRepositoryInterface $keycloakRepository,
        private UrlMatcherInterface         $matcher,
        private ResponseFactoryInterface    $responseFactory,
        private ContainerInterface          $container,
        private ?JwtDecoderInterface        $jwtDecoder = null)
    {
    }

    /**
     * {@inheritdoc}
     */
    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $actioPermissions = empty($this->permissions) ? $this->getActionPermissions($request) : array_map(fn($permission) => $this->callPermissionClaimsUserFunc($permission, $request), $this->permissions);
        if (!empty($actioPermissions)) {
            $token = $this->getAuthorizationToken($request);
            if ($token !== null) {
                try {
                    $jwtPayload = ($this->jwtDecoder !== null ? $this->jwtDecoder : new JwtDecoder())->decode($token);
                    if (property_exists($jwtPayload, 'authorization')) {
                        if ($this->tokenHasPermissions($jwtPayload->authorization, $actioPermissions)) {
                            $request = $request->withAttribute(self::class, $jwtPayload);
                            return $handler->handle($request);
                        } else {
                            return $this->forbiddenResponse(['error' => 'access_denied']);
                        }
                    } else {
                        $permissionTicketResult = $this->keycloakRepository->getPermissionTicket(
                            $token,
                            $this->convertToRequestPermissionTicketFormat($actioPermissions)
                        );
                        $permissionTicketResponse = $permissionTicketResult->permissionTicketResponse;
                        if ($permissionTicketResponse !== null) {
                            $response = $this->responseFactory->createResponse(Status::UNAUTHORIZED);
                            $response = $response->withHeader(Header::WWW_AUTHENTICATE, "UMA realm=\"{$permissionTicketResponse->realm}\", as_uri=\"{$permissionTicketResponse->asUri}\", ticket=\"{$permissionTicketResponse->ticket}\"");
                            return $response;
                        } else {
                            $response = $this->responseFactory->createResponse($permissionTicketResult->responseStatusCode)->withHeader(Header::CONTENT_TYPE, 'application/json');
                            $response->getBody()->write(json_encode($permissionTicketResult->errors));
                            return $response;
                        }
                    }
                } catch (DomainException|UnexpectedValueException) {
                    return $this->forbiddenResponse();
                }
            } else {
                return $this->forbiddenResponse();
            }
        }

        return $handler->handle($request);
    }

    private function getActionPermissions(ServerRequestInterface $request): array
    {
        $actionPermissions = [];
        $result = $this->matcher->match($request);
        if ($result->isSuccess()) {
            try {
                $middlewares = $result->route()->getData('enabledMiddlewares');
                if (!empty($middlewares)) {
                    $middlewareDefinition = $middlewares[count($middlewares) - 1];
                    if (!is_callable($middlewareDefinition)) {
                        $refClass = new ReflectionClass(is_array($middlewareDefinition) ? $middlewareDefinition[0] : $middlewareDefinition);
                        $refMethod = $refClass->getMethod(is_array($middlewareDefinition) ? $middlewareDefinition[1] : '__invoke');
                        $attributes = $refMethod->getAttributes(Permission::class);
                        foreach ($attributes as $attribute) {
                            $arguments = $attribute->getArguments();
                            if (!empty($arguments)) {
                                $claims = $arguments[2] ?? [];
                                foreach ($claims as $key => $value) {
                                    $claims[$key] = $this->callClaimValueUserFunc($value, $request);
                                }
                                $actionPermissions[] = new Permission(
                                    $arguments[0],
                                    $arguments[1] ?? [],
                                    $claims
                                );
                            }
                        }
                    }
                }
            } catch (ReflectionException) {
                return [];
            }
        }

        return $actionPermissions;
    }

    private function callPermissionClaimsUserFunc(
        Permission             $permission,
        ServerRequestInterface $request
    ): Permission
    {
        $claims = $permission->claims;
        foreach ($claims as $key => $value) {
            $claims[$key] = $this->callClaimValueUserFunc($value, $request);
        }
        return new Permission(
            $permission->resource,
            $permission->scopes,
            $claims
        );
    }

    private function callClaimValueUserFunc(
        mixed                  $claimValue,
        ServerRequestInterface $request
    ): mixed
    {
        if (
            is_array($claimValue) &&
            count($claimValue) > 2 &&
            $claimValue[0] === '__container_entry_identifier'
        ) {
            $args = $claimValue[3] ?? [];
            for ($i = 0; $i < count($args); $i++) {
                if ($args[$i] === '__request') {
                    $args[$i] = $request;
                }
            }
            return call_user_func_array(
                array($this->container->get($claimValue[1]), $claimValue[2]),
                $args
            );
        }

        return $claimValue;
    }

    private function forbiddenResponse(array $errors = ['error' => 'invalid_bearer_token']): ResponseInterface
    {
        $response = $this->responseFactory->createResponse(Status::FORBIDDEN)->withHeader(Header::CONTENT_TYPE, 'application/json');
        $response->getBody()->write(json_encode($errors));
        return $response;
    }

    private function getAuthorizationToken(ServerRequestInterface $request): ?string
    {
        $authHeaders = $request->getHeader($this->headerName);
        $authHeader = reset($authHeaders);
        if (!empty($authHeader) && preg_match($this->headerTokenPattern, $authHeader, $matches)) {
            return $matches[1];
        }

        return null;
    }

    private function tokenHasPermissions(
        stdClass $authorization,
        array    $actionPermissions
    ): bool
    {
        if (
            property_exists($authorization, 'permissions') &&
            is_array($authorization->permissions)
        ) {
            $jwtPermissions = $authorization->permissions;
            foreach ($actionPermissions as $actionPermission) {
                $isResourceFound = false;
                foreach ($jwtPermissions as $jwtPermission) {
                    if ($actionPermission->resource === $jwtPermission->rsname) {
                        $isResourceFound = true;

                        foreach ($actionPermission->scopes as $actionScope) {
                            if (!in_array($actionScope, $jwtPermission->scopes)) {
                                return false;
                            }
                        }

                        foreach ($actionPermission->claims as $actionClaimKey => $actionClaimValues) {
                            $actionClaimValues = is_array($actionClaimValues) ? $actionClaimValues : [$actionClaimValues];
                            $jwtClaims = $jwtPermission->claims;
                            if (property_exists($jwtClaims, $actionClaimKey)) {
                                $jwtClaimValues = ((array) $jwtClaims)[$actionClaimKey];
                                foreach ($actionClaimValues as $actionClaimValue) {
                                    if (!in_array($actionClaimValue, $jwtClaimValues)) {
                                        return false;
                                    }
                                }
                            } else {
                                return false;
                            }
                        }

                        break;
                    }
                }
                if (!$isResourceFound) {
                    return false;
                }
            }
        } else {
            return false;
        }

        return true;
    }

    private function convertToRequestPermissionTicketFormat(array $actionPermissions): array
    {
        $permissions = [];
        foreach ($actionPermissions as $actionPermission) {
            $permissions[] = [
                "resource_id" => $actionPermission->resource,
                "resource_scopes" => $actionPermission->scopes,
                "claims" => $actionPermission->claims
            ];
        }

        return $permissions;
    }

    /**
     * @param string $headerName Authorization header name.
     *
     * @return self
     */
    public function withHeaderName(string $headerName): self
    {
        $new = clone $this;
        $new->headerName = $headerName;
        return $new;
    }

    /**
     * @param string $headerTokenPattern Regular expression to use for getting a token from authorization header.
     * Token value should match first capturing group.
     *
     * @return self
     */
    public function withHeaderTokenPattern(string $headerTokenPattern): self
    {
        $new = clone $this;
        $new->headerTokenPattern = $headerTokenPattern;
        return $new;
    }

    /**
     * @param array $permissions - The array contains instances of the Klsoft\Yii3KeycloakAuthz\Permission class.
     *
     * @return self
     */
    public function withPermissions(array $permissions): self
    {
        $new = clone $this;
        $new->permissions = array_filter($permissions, fn($item) => $item instanceof Permission);
        return $new;
    }
}
