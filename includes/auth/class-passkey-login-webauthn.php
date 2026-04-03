<?php
/**
 * WebAuthn service.
 *
 * @package devch-passkey-login
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Passkey_Login_WebAuthn {
	private const USER_VERIFICATION     = 'preferred';
	private const MAX_PASSKEYS_PER_USER = 10;
	private const DEFAULT_PASSKEY_NAME  = 'My Passkey';

	/**
	 * Challenge persistence service.
	 *
	 * @var Passkey_Login_Challenge
	 */
	private Passkey_Login_Challenge $challenge_store;

	/**
	 * Credential persistence service.
	 *
	 * @var Passkey_Login_Credential
	 */
	private Passkey_Login_Credential $credential_store;

	public function __construct() {
		$this->challenge_store  = new Passkey_Login_Challenge();
		$this->credential_store = new Passkey_Login_Credential();
	}

	public function begin_registration( int $user_id ) {
		if ( $user_id <= 0 ) {
			return new WP_Error( 'devch_passkey_login_invalid_user', __( 'Invalid user.', 'devch-passkey-login' ), array( 'status' => 400 ) );
		}

		$rp        = $this->get_relying_party();
		$user      = get_userdata( $user_id );
		$challenge = $this->challenge_store->create( $user_id, 'register' );
		if ( '' === $challenge ) {
			return new WP_Error( 'devch_passkey_login_challenge_unavailable', __( 'Could not initialize passkey registration.', 'devch-passkey-login' ), array( 'status' => 500 ) );
		}

		if ( ! $user instanceof WP_User ) {
			return new WP_Error( 'devch_passkey_login_invalid_user', __( 'User not found.', 'devch-passkey-login' ), array( 'status' => 404 ) );
		}

		$exclude_credentials = array();
		foreach ( $this->credential_store->get_by_user( $user_id ) as $credential ) {
			$exclude_credentials[] = array(
				'id'   => $credential['credential_id'],
				'type' => 'public-key',
			);
		}

		return array(
			'challenge'              => $challenge,
			'rp'                     => $rp,
			'user'                   => array(
				'id'          => Passkey_Login_Crypto::base64url_encode( (string) $user_id ),
				'name'        => $user->user_login,
				'displayName' => $user->display_name,
			),
			'pubKeyCredParams'       => array(
				array(
					'type' => 'public-key',
					'alg'  => -7,
				),
				array(
					'type' => 'public-key',
					'alg'  => -257,
				),
			),
			'timeout'                => 60000,
			'attestation'            => 'none',
			'excludeCredentials'     => $exclude_credentials,
			'authenticatorSelection' => array(
				'residentKey'      => 'preferred',
				'userVerification' => self::USER_VERIFICATION,
			),
		);
	}

	public function complete_registration( int $user_id, array $response ) {
		$challenge = Passkey_Login_Sanitizer::text( $response['challenge'] ?? '' );
		$origin    = esc_url_raw( wp_unslash( (string) ( $response['origin'] ?? '' ) ) );
		$name      = Passkey_Login_Sanitizer::text( $response['name'] ?? '' );

		if ( '' === $challenge || '' === $origin ) {
			return new WP_Error( 'devch_passkey_login_invalid_payload', __( 'Invalid registration payload.', 'devch-passkey-login' ), array( 'status' => 400 ) );
		}

		if ( ! $this->validate_origin( $origin ) ) {
			return new WP_Error( 'devch_passkey_login_invalid_origin', __( 'Invalid origin.', 'devch-passkey-login' ), array( 'status' => 403 ) );
		}

		$serializer = $this->create_serializer();
		if ( is_wp_error( $serializer ) ) {
			return $serializer;
		}

		$user = get_userdata( $user_id );
		if ( ! $user instanceof WP_User ) {
			return new WP_Error( 'devch_passkey_login_invalid_user', __( 'User not found.', 'devch-passkey-login' ), array( 'status' => 404 ) );
		}

		$public_key_credential = $this->parse_public_key_credential( $response, $serializer );
		if ( is_wp_error( $public_key_credential ) ) {
			return $public_key_credential;
		}

		if ( ! $public_key_credential->getResponse() instanceof \Webauthn\AuthenticatorAttestationResponse ) {
			return new WP_Error( 'devch_passkey_login_invalid_payload', __( 'Invalid registration response.', 'devch-passkey-login' ), array( 'status' => 400 ) );
		}

		if ( ! $this->challenge_store->verify_and_consume( $challenge, 'register', $user_id ) ) {
			return new WP_Error( 'devch_passkey_login_invalid_challenge', __( 'Challenge expired or invalid.', 'devch-passkey-login' ), array( 'status' => 400 ) );
		}

		if ( $this->credential_store->count_by_user( $user_id ) >= self::MAX_PASSKEYS_PER_USER ) {
			return new WP_Error( 'devch_passkey_login_limit_reached', __( 'Maximum number of passkeys reached for this account.', 'devch-passkey-login' ), array( 'status' => 400 ) );
		}

		$creation_options = $this->build_creation_options( $user, $challenge );
		$validator        = $this->create_attestation_validator( $serializer );
		$request          = $this->create_server_request( $this->get_relying_party_host() );

		try {
			$public_key_credential_source = $validator->check(
				$public_key_credential->getResponse(),
				$creation_options,
				$request,
				array( $this->get_relying_party_host() )
			);
		} catch ( Throwable $exception ) {
			Passkey_Login_Logger::audit(
				'passkey_registration_verification_failed',
				'Passkey registration verification failed.',
				array( 'error' => $exception->getMessage() ),
				'warning',
				$user_id
			);
			return new WP_Error( 'devch_passkey_login_registration_failed', __( 'Passkey verification failed.', 'devch-passkey-login' ), array( 'status' => 400 ) );
		}

		if ( '' === $name ) {
			$name = self::DEFAULT_PASSKEY_NAME;
		}

		$credential_id_b64 = Passkey_Login_Crypto::base64url_encode( $public_key_credential_source->getPublicKeyCredentialId() );
		$serialized_source = $this->serialize_object( $public_key_credential_source, $serializer );
		if ( '' === $serialized_source ) {
			return new WP_Error( 'devch_passkey_login_registration_failed', __( 'Could not save credential.', 'devch-passkey-login' ), array( 'status' => 500 ) );
		}

		$credential_pk = $this->credential_store->save(
			$user_id,
			$credential_id_b64,
			$serialized_source,
			(int) $public_key_credential_source->getCounter(),
			$public_key_credential_source->getTransports(),
			$name
		);

		if ( 0 === $credential_pk ) {
			return new WP_Error( 'devch_passkey_login_registration_failed', __( 'Could not save credential.', 'devch-passkey-login' ), array( 'status' => 500 ) );
		}

		Passkey_Login_Logger::audit( 'passkey_registered', 'User registered a passkey credential.', array( 'credential_pk' => $credential_pk ) );

		return array(
			'credential_id' => $credential_id_b64,
			'credential_pk' => $credential_pk,
		);
	}

	public function begin_authentication( ?int $user_id = null ) {
		$challenge = $this->challenge_store->create( $user_id, 'authenticate' );
		if ( '' === $challenge ) {
			return new WP_Error( 'devch_passkey_login_challenge_unavailable', __( 'Could not initialize passkey authentication.', 'devch-passkey-login' ), array( 'status' => 500 ) );
		}

		$allow = array();
		if ( $user_id ) {
			foreach ( $this->credential_store->get_by_user( $user_id ) as $credential ) {
				$allow[] = array(
					'id'   => $credential['credential_id'],
					'type' => 'public-key',
				);
			}
		}

		return array(
			'challenge'        => $challenge,
			'timeout'          => 60000,
			'rpId'             => $this->get_relying_party()['id'],
			'allowCredentials' => $allow,
			'userVerification' => self::USER_VERIFICATION,
		);
	}

	public function complete_authentication( array $response ) {
		$challenge = Passkey_Login_Sanitizer::text( $response['challenge'] ?? '' );
		$origin    = esc_url_raw( wp_unslash( (string) ( $response['origin'] ?? '' ) ) );

		if ( '' === $challenge || '' === $origin ) {
			return new WP_Error( 'devch_passkey_login_invalid_payload', __( 'Invalid authentication payload.', 'devch-passkey-login' ), array( 'status' => 400 ) );
		}

		if ( ! $this->validate_origin( $origin ) ) {
			return new WP_Error( 'devch_passkey_login_invalid_origin', __( 'Invalid origin.', 'devch-passkey-login' ), array( 'status' => 403 ) );
		}

		$serializer = $this->create_serializer();
		if ( is_wp_error( $serializer ) ) {
			return $serializer;
		}

		$public_key_credential = $this->parse_public_key_credential( $response, $serializer );
		if ( is_wp_error( $public_key_credential ) ) {
			return $public_key_credential;
		}

		$assertion_response = $public_key_credential->getResponse();
		if ( ! $assertion_response instanceof \Webauthn\AuthenticatorAssertionResponse ) {
			return new WP_Error( 'devch_passkey_login_invalid_payload', __( 'Invalid authentication response.', 'devch-passkey-login' ), array( 'status' => 400 ) );
		}

		$credential_id_b64 = Passkey_Login_Crypto::base64url_encode( $public_key_credential->getRawId() );
		$credential        = $this->credential_store->get_by_credential_id( $credential_id_b64 );
		if ( ! is_array( $credential ) ) {
			return new WP_Error( 'devch_passkey_login_credential_not_found', __( 'This passkey is invalid. Please use password login and register a new passkey.', 'devch-passkey-login' ), array( 'status' => 404 ) );
		}

		$user_id = isset( $credential['user_id'] ) ? (int) $credential['user_id'] : 0;
		if ( $user_id <= 0 ) {
			return new WP_Error( 'devch_passkey_login_invalid_user', __( 'Credential is not linked to a user.', 'devch-passkey-login' ), array( 'status' => 400 ) );
		}

		if ( ! $this->challenge_store->verify_and_consume( $challenge, 'authenticate' ) ) {
			return new WP_Error( 'devch_passkey_login_invalid_challenge', __( 'Challenge expired or invalid.', 'devch-passkey-login' ), array( 'status' => 400 ) );
		}

		$public_key_credential_source = $this->credential_store->get_public_key_credential_source( $credential, $serializer );
		if ( ! $public_key_credential_source instanceof \Webauthn\PublicKeyCredentialSource ) {
			return new WP_Error( 'devch_passkey_login_credential_not_found', __( 'This passkey is invalid. Please use password login and register a new passkey.', 'devch-passkey-login' ), array( 'status' => 404 ) );
		}

		$request_options = $this->build_request_options(
			$challenge,
			array(
				array(
					'id'   => $credential_id_b64,
					'type' => 'public-key',
				),
			)
		);

		$validator = $this->create_assertion_validator( $serializer );
		$request   = $this->create_server_request( $this->get_relying_party_host() );

		try {
			$validated_source = $validator->check(
				$public_key_credential_source->getPublicKeyCredentialId(),
				$assertion_response,
				$request_options,
				$request,
				$assertion_response->getUserHandle(),
				array( $this->get_relying_party_host() )
			);
		} catch ( Throwable $exception ) {
			Passkey_Login_Logger::audit(
				'passkey_authentication_verification_failed',
				'Passkey authentication verification failed.',
				array(
					'credential_pk' => (int) $credential['id'],
					'error'         => $exception->getMessage(),
				),
				'warning',
				$user_id
			);
			return new WP_Error( 'devch_passkey_login_authentication_failed', __( 'This passkey is invalid. Please use password login and register a new passkey.', 'devch-passkey-login' ), array( 'status' => 403 ) );
		}

		$serialized_source = $this->serialize_object( $validated_source, $serializer );
		if ( '' === $serialized_source ) {
			return new WP_Error( 'devch_passkey_login_authentication_failed', __( 'This passkey is invalid. Please use password login and register a new passkey.', 'devch-passkey-login' ), array( 'status' => 403 ) );
		}

		$this->credential_store->update_after_authentication(
			(int) $credential['id'],
			(int) $validated_source->getCounter(),
			$serialized_source
		);
		Passkey_Login_Logger::audit( 'passkey_authenticated', 'User authenticated with passkey.', array( 'credential_pk' => (int) $credential['id'] ), 'info', $user_id );

		return array( 'user_id' => $user_id );
	}

	private function get_relying_party(): array {
		$network = new Passkey_Login_Network();
		$rp_id   = $network->get_rp_id();

		return array(
			'id'   => $rp_id,
			'name' => wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ),
		);
	}

	private function validate_origin( string $origin ): bool {
		$allowed_origins = Passkey_Login_Settings::allowed_origins();
		if ( ! empty( $allowed_origins ) ) {
			return in_array( $origin, $allowed_origins, true );
		}

		$origin_parts = wp_parse_url( $origin );
		if ( ! is_array( $origin_parts ) || empty( $origin_parts['host'] ) ) {
			return false;
		}

		$rp_id = $this->get_relying_party()['id'];
		$host  = (string) $origin_parts['host'];

		if ( ! ( $host === $rp_id || ( '' !== $rp_id && substr( $host, -1 * ( strlen( $rp_id ) + 1 ) ) === '.' . $rp_id ) ) ) {
			return false;
		}

		$scheme = isset( $origin_parts['scheme'] ) ? strtolower( (string) $origin_parts['scheme'] ) : '';
		if ( 'https' !== $scheme && 'localhost' !== $host ) {
			return false;
		}

		return true;
	}

	private function build_creation_options( WP_User $user, string $challenge ): \Webauthn\PublicKeyCredentialCreationOptions {
		$rp            = $this->get_relying_party();
		$challenge_raw = Passkey_Login_Crypto::base64url_decode( $challenge );
		$exclude       = array();

		foreach ( $this->credential_store->get_by_user( (int) $user->ID ) as $credential ) {
			$exclude[] = new \Webauthn\PublicKeyCredentialDescriptor(
				'public-key',
				Passkey_Login_Crypto::base64url_decode( (string) $credential['credential_id'] )
			);
		}

		return \Webauthn\PublicKeyCredentialCreationOptions::create(
			new \Webauthn\PublicKeyCredentialRpEntity( (string) $rp['name'], (string) $rp['id'] ),
			new \Webauthn\PublicKeyCredentialUserEntity( $user->user_login, (string) $user->ID, $user->display_name ),
			$challenge_raw,
			array(
				new \Webauthn\PublicKeyCredentialParameters( 'public-key', -7 ),
				new \Webauthn\PublicKeyCredentialParameters( 'public-key', -257 ),
			)
		)
			->excludeCredentials( $exclude )
			->setAuthenticatorSelection( new \Webauthn\AuthenticatorSelectionCriteria( null, false, self::USER_VERIFICATION, 'preferred' ) )
			->setAttestation( 'none' )
			->setTimeout( 60000 );
	}

	private function build_request_options( string $challenge, array $allow_credentials ): \Webauthn\PublicKeyCredentialRequestOptions {
		$challenge_raw = Passkey_Login_Crypto::base64url_decode( $challenge );
		$allow         = array();

		foreach ( $allow_credentials as $credential ) {
			if ( empty( $credential['id'] ) ) {
				continue;
			}
			$allow[] = new \Webauthn\PublicKeyCredentialDescriptor(
				'public-key',
				Passkey_Login_Crypto::base64url_decode( (string) $credential['id'] )
			);
		}

		return \Webauthn\PublicKeyCredentialRequestOptions::create( $challenge_raw )
			->setRpId( $this->get_relying_party()['id'] )
			->allowCredentials( $allow )
			->setUserVerification( self::USER_VERIFICATION )
			->setTimeout( 60000 );
	}

	private function parse_public_key_credential( array $payload, object $serializer ) {
		if ( ! method_exists( $serializer, 'denormalize' ) ) {
			return new WP_Error( 'devch_passkey_login_server_error', __( 'Passkey verification service is unavailable.', 'devch-passkey-login' ), array( 'status' => 500 ) );
		}

		try {
			$public_key_credential = $serializer->denormalize( $payload, \Webauthn\PublicKeyCredential::class );
		} catch ( Throwable $exception ) {
			return new WP_Error( 'devch_passkey_login_invalid_payload', __( 'Invalid passkey payload.', 'devch-passkey-login' ), array( 'status' => 400 ) );
		}

		if ( ! $public_key_credential instanceof \Webauthn\PublicKeyCredential ) {
			return new WP_Error( 'devch_passkey_login_invalid_payload', __( 'Invalid passkey payload.', 'devch-passkey-login' ), array( 'status' => 400 ) );
		}

		return $public_key_credential;
	}

	private function create_serializer() {
		if ( ! class_exists( '\Webauthn\AuthenticatorAttestationResponseValidator' ) || ! class_exists( '\Webauthn\PublicKeyCredentialLoader' ) || ! class_exists( '\Webauthn\AttestationStatement\AttestationObjectLoader' ) ) {
			return new WP_Error( 'devch_passkey_login_server_error', __( 'WebAuthn library is not installed. Run composer install.', 'devch-passkey-login' ), array( 'status' => 500 ) );
		}

		$manager = new \Webauthn\AttestationStatement\AttestationStatementSupportManager();
		$manager->add( new \Webauthn\AttestationStatement\NoneAttestationStatementSupport() );

		$attestation_loader = \Webauthn\AttestationStatement\AttestationObjectLoader::create( $manager );
		$credential_loader  = \Webauthn\PublicKeyCredentialLoader::create( $attestation_loader );

		return new class( $credential_loader ) {
			/**
			 * WebAuthn public key credential loader.
			 *
			 * @var \Webauthn\PublicKeyCredentialLoader
			 */
			private \Webauthn\PublicKeyCredentialLoader $credential_loader;

			public function __construct( \Webauthn\PublicKeyCredentialLoader $credential_loader ) {
				$this->credential_loader = $credential_loader;
			}

			public function denormalize( array $data, string $type ) {
				if ( 'Webauthn\\PublicKeyCredential' === $type ) {
					return $this->credential_loader->load( wp_json_encode( $data ) );
				}

				if ( 'Webauthn\\PublicKeyCredentialSource' === $type ) {
					return \Webauthn\PublicKeyCredentialSource::createFromArray( $data );
				}

				throw new InvalidArgumentException( 'Unsupported denormalization type.' );
			}

			public function serialize( $value, string $format ): string {
				if ( 'json' !== $format || ! is_object( $value ) || ! $value instanceof \JsonSerializable ) {
					return '';
				}

				$serialized = wp_json_encode( $value );
				return is_string( $serialized ) ? $serialized : '';
			}
		};
	}

	private function create_repository_adapter( object $serializer ): \Webauthn\PublicKeyCredentialSourceRepository {
		$store = $this->credential_store;

		return new class( $store, $serializer ) implements \Webauthn\PublicKeyCredentialSourceRepository {
			/**
			 * Credential store.
			 *
			 * @var Passkey_Login_Credential
			 */
			private Passkey_Login_Credential $store;

			/**
			 * WebAuthn serializer adapter.
			 *
			 * @var object
			 */
			private object $serializer;

			public function __construct( Passkey_Login_Credential $store, object $serializer ) {
				$this->store      = $store;
				$this->serializer = $serializer;
			}

			public function findOneByCredentialId( string $public_key_credential_id ): ?\Webauthn\PublicKeyCredentialSource {
				$credential = $this->store->get_by_credential_id( Passkey_Login_Crypto::base64url_encode( $public_key_credential_id ) );
				if ( ! is_array( $credential ) ) {
					return null;
				}

				return $this->store->get_public_key_credential_source( $credential, $this->serializer );
			}

			public function findAllForUserEntity( \Webauthn\PublicKeyCredentialUserEntity $public_key_credential_user_entity ): array {
				$credentials = array();
				foreach ( $this->store->get_by_user( (int) $public_key_credential_user_entity->getId() ) as $credential ) {
					$source = $this->store->get_public_key_credential_source( $credential, $this->serializer );
					if ( $source instanceof \Webauthn\PublicKeyCredentialSource ) {
						$credentials[] = $source;
					}
				}

				return $credentials;
			}

			public function saveCredentialSource( \Webauthn\PublicKeyCredentialSource $public_key_credential_source ): void {
				$credential = $this->store->get_by_credential_id( Passkey_Login_Crypto::base64url_encode( $public_key_credential_source->getPublicKeyCredentialId() ) );
				if ( ! is_array( $credential ) || ! isset( $credential['id'] ) ) {
					return;
				}

				$this->store->update_after_authentication(
					(int) $credential['id'],
					(int) $public_key_credential_source->getCounter(),
					wp_json_encode( $public_key_credential_source )
				);
			}
		};
	}

	private function create_attestation_validator( object $serializer ): \Webauthn\AuthenticatorAttestationResponseValidator {
		$manager = new \Webauthn\AttestationStatement\AttestationStatementSupportManager();
		$manager->add( new \Webauthn\AttestationStatement\NoneAttestationStatementSupport() );

		return new \Webauthn\AuthenticatorAttestationResponseValidator(
			$manager,
			$this->create_repository_adapter( $serializer ),
			new \Webauthn\TokenBinding\IgnoreTokenBindingHandler(),
			new \Webauthn\AuthenticationExtensions\ExtensionOutputCheckerHandler()
		);
	}

	private function create_assertion_validator( object $serializer ): \Webauthn\AuthenticatorAssertionResponseValidator {
		$factory = new \Cose\Algorithm\ManagerFactory();
		$factory->add( 'RS1', new \Cose\Algorithm\Signature\RSA\RS1() );
		$factory->add( 'RS256', new \Cose\Algorithm\Signature\RSA\RS256() );
		$factory->add( 'RS384', new \Cose\Algorithm\Signature\RSA\RS384() );
		$factory->add( 'RS512', new \Cose\Algorithm\Signature\RSA\RS512() );
		$factory->add( 'PS256', new \Cose\Algorithm\Signature\RSA\PS256() );
		$factory->add( 'PS384', new \Cose\Algorithm\Signature\RSA\PS384() );
		$factory->add( 'PS512', new \Cose\Algorithm\Signature\RSA\PS512() );
		$factory->add( 'ES256', new \Cose\Algorithm\Signature\ECDSA\ES256() );
		$factory->add( 'ES256K', new \Cose\Algorithm\Signature\ECDSA\ES256K() );
		$factory->add( 'ES384', new \Cose\Algorithm\Signature\ECDSA\ES384() );
		$factory->add( 'ES512', new \Cose\Algorithm\Signature\ECDSA\ES512() );
		$factory->add( 'Ed25519', new \Cose\Algorithm\Signature\EdDSA\Ed25519() );

		$algorithm_manager = $factory->create( array( 'RS256', 'RS512', 'PS256', 'PS512', 'ES256', 'ES512', 'Ed25519' ) );

		return new \Webauthn\AuthenticatorAssertionResponseValidator(
			$this->create_repository_adapter( $serializer ),
			new \Webauthn\TokenBinding\IgnoreTokenBindingHandler(),
			new \Webauthn\AuthenticationExtensions\ExtensionOutputCheckerHandler(),
			$algorithm_manager
		);
	}

	private function create_server_request( string $host ): \Psr\Http\Message\ServerRequestInterface {
		// phpcs:disable Generic.CodeAnalysis.UnusedFunctionParameter.Found,Universal.NamingConventions.NoReservedKeywordParameterNames.Found,WordPress.NamingConventions.ValidVariableName.VariableNotSnakeCase.Found
		return new class( $host ) implements \Psr\Http\Message\ServerRequestInterface {
			/**
			 * Request host.
			 *
			 * @var string
			 */
			private string $host;

			public function __construct( string $host ) {
				$this->host = $host;
			}

			public function getProtocolVersion(): string {
				return '1.1'; }
			public function withProtocolVersion( $version ): \Psr\Http\Message\MessageInterface {
				return $this; }
			public function getHeaders(): array {
				return array(); }
			public function hasHeader( $name ): bool {
				return false; }
			public function getHeader( $name ): array {
				return array(); }
			public function getHeaderLine( $name ): string {
				return ''; }
			public function withHeader( $name, $value ): \Psr\Http\Message\MessageInterface {
				unset( $name, $value );
				return $this; }
			public function withAddedHeader( $name, $value ): \Psr\Http\Message\MessageInterface {
				unset( $name, $value );
				return $this; }
			public function withoutHeader( $name ): \Psr\Http\Message\MessageInterface {
				return $this; }
			public function getBody(): \Psr\Http\Message\StreamInterface {
				return new class() implements \Psr\Http\Message\StreamInterface {
					public function __toString(): string {
						return ''; }
					public function close(): void {}
					public function detach() {
						return null; }
					public function getSize() {
						return null; }
					public function tell(): int {
						return 0; }
					public function eof(): bool {
						return true; }
					public function isSeekable(): bool {
						return false; }
					public function seek( $offset, $whence = SEEK_SET ): void {}
					public function rewind(): void {}
					public function isWritable(): bool {
						return false; }
					public function write( $data_string ): int {
						unset( $data_string );
						return 0; }
					public function isReadable(): bool {
						return false; }
					public function read( $length ): string {
						return ''; }
					public function getContents(): string {
						return ''; }
					public function getMetadata( $key = null ) {
						return null; }
				}; }
			public function withBody( \Psr\Http\Message\StreamInterface $body ): \Psr\Http\Message\MessageInterface {
				return $this; }
			public function getRequestTarget(): string {
				return '/'; }
			public function withRequestTarget( $request_target ): \Psr\Http\Message\RequestInterface {
				return $this; }
			public function getMethod(): string {
				return 'POST'; }
			public function withMethod( $method ): \Psr\Http\Message\RequestInterface {
				return $this; }
			public function getUri(): \Psr\Http\Message\UriInterface {
				return new class( $this->host ) implements \Psr\Http\Message\UriInterface {
					/**
					 * URI host.
					 *
					 * @var string
					 */
					private string $host;

					public function __construct( string $host ) {
						$this->host = $host; }
					public function getScheme(): string {
						return 'https'; }
					public function getAuthority(): string {
						return $this->host; }
					public function getUserInfo(): string {
						return ''; }
					public function getHost(): string {
						return $this->host; }
					public function getPort(): ?int {
						return null; }
					public function getPath(): string {
						return '/'; }
					public function getQuery(): string {
						return ''; }
					public function getFragment(): string {
						return ''; }
					public function withScheme( $scheme ): \Psr\Http\Message\UriInterface {
						return $this; }
					public function withUserInfo( $user, $password = null ): \Psr\Http\Message\UriInterface {
						unset( $user, $password );
						return $this; }
					public function withHost( $host ): \Psr\Http\Message\UriInterface {
						return $this; }
					public function withPort( $port ): \Psr\Http\Message\UriInterface {
						return $this; }
					public function withPath( $path ): \Psr\Http\Message\UriInterface {
						return $this; }
					public function withQuery( $query ): \Psr\Http\Message\UriInterface {
						return $this; }
					public function withFragment( $fragment ): \Psr\Http\Message\UriInterface {
						return $this; }
					public function __toString(): string {
						return 'https://' . $this->host . '/'; }
				}; }
			public function withUri( \Psr\Http\Message\UriInterface $uri, $preserve_host = false ): \Psr\Http\Message\RequestInterface {
				unset( $uri, $preserve_host );
				return $this; }
			public function getServerParams(): array {
				return array(); }
			public function getCookieParams(): array {
				return array(); }
			public function withCookieParams( array $cookies ): \Psr\Http\Message\ServerRequestInterface {
				return $this; }
			public function getQueryParams(): array {
				return array(); }
			public function withQueryParams( array $query ): \Psr\Http\Message\ServerRequestInterface {
				return $this; }
			public function getUploadedFiles(): array {
				return array(); }
			public function withUploadedFiles( array $uploaded_files ): \Psr\Http\Message\ServerRequestInterface {
				return $this; }
			public function getParsedBody() {
				return null; }
			public function withParsedBody( $data ): \Psr\Http\Message\ServerRequestInterface {
				return $this; }
			public function getAttributes(): array {
				return array(); }
			public function getAttribute( $name, $default_value = null ) {
				return $default_value; }
			public function withAttribute( $name, $value ): \Psr\Http\Message\ServerRequestInterface {
				unset( $name, $value );
				return $this; }
			public function withoutAttribute( $name ): \Psr\Http\Message\ServerRequestInterface {
				return $this; }
		};
		// phpcs:enable
	}

	private function serialize_object( object $value, object $serializer ): string {
		if ( ! method_exists( $serializer, 'serialize' ) ) {
			return '';
		}

		try {
			$serialized = $serializer->serialize( $value, 'json' );
		} catch ( Throwable $exception ) {
			return '';
		}

		return is_string( $serialized ) ? $serialized : '';
	}

	private function get_relying_party_host(): string {
		$rp_id = (string) $this->get_relying_party()['id'];
		if ( '' !== $rp_id ) {
			return $rp_id;
		}

		$host = wp_parse_url( home_url( '/' ), PHP_URL_HOST );
		if ( is_string( $host ) && '' !== $host ) {
			return $host;
		}

		return isset( $_SERVER['HTTP_HOST'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_HOST'] ) ) : '';
	}

	private function get_default_origin(): string {
		$parts = wp_parse_url( home_url( '/' ) );
		if ( ! is_array( $parts ) || empty( $parts['host'] ) ) {
			return '';
		}

		$scheme = isset( $parts['scheme'] ) ? strtolower( (string) $parts['scheme'] ) : 'https';
		$origin = $scheme . '://' . (string) $parts['host'];

		if ( isset( $parts['port'] ) ) {
			$port             = (int) $parts['port'];
			$is_default_https = ( 'https' === $scheme && 443 === $port );
			$is_default_http  = ( 'http' === $scheme && 80 === $port );
			if ( ! $is_default_https && ! $is_default_http && $port > 0 ) {
				$origin .= ':' . $port;
			}
		}

		return $origin;
	}
}
