<?php

/**
 * Advanced Spam Analysis Class
 *
 * File: includes/advanced-analysis.php
 * Contains advanced detection methods:
 * - Shannon entropy analysis
 * - Unicode homoglyph detection
 * - IP-based registration velocity
 * - Enhanced pattern matching
 * - Levenshtein similarity for username clusters
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SpamDetective_AdvancedAnalysis {

	/**
	 * Extended suspicious TLDs list
	 */
	private static $suspicious_tlds = [
		// Free/cheap TLDs commonly abused
		'.tk',
		'.ml',
		'.ga',
		'.cf',
		'.gq',
		'.pw',
		'.cc',
		'.ws',
		'.xyz',
		'.top',
		'.buzz',
		'.click',
		'.link',
		'.work',
		'.site',
		'.online',
		'.live',
		'.store',
		'.icu',
		'.best',
		'.monster',
		'.rest',
		'.fit',
		'.uno',
		'.cam',
		'.bid',
		'.win',
		'.download',
		'.stream',
		'.racing',
		'.review',
		'.trade',
		'.webcam',
		'.date',
		'.faith',
		'.party',
		'.science',
		'.cricket',
		'.accountant',
		'.loan',
		'.men',
		'.gdn',
	];

	/**
	 * Unicode homoglyphs that look like ASCII
	 * Used by spammers to bypass filters
	 */
	private static $homoglyphs = [
		'а' => 'a', // Cyrillic
		'е' => 'e',
		'о' => 'o',
		'р' => 'p',
		'с' => 'c',
		'х' => 'x',
		'у' => 'y',
		'і' => 'i', // Ukrainian
		'ј' => 'j', // Serbian
		'ѕ' => 's',
		'ԁ' => 'd',
		'ɡ' => 'g', // Latin small letter script g
		'ɩ' => 'i',
		'ո' => 'n', // Armenian
		'ս' => 'u',
		'ԝ' => 'w',
		'ᴀ' => 'a', // Small caps
		'ʙ' => 'b',
		'ᴄ' => 'c',
		'ᴅ' => 'd',
		'ᴇ' => 'e',
		'ғ' => 'f',
		'ɢ' => 'g',
		'ʜ' => 'h',
		'ɪ' => 'i',
		'ᴊ' => 'j',
		'ᴋ' => 'k',
		'ʟ' => 'l',
		'ᴍ' => 'm',
		'ɴ' => 'n',
		'ᴏ' => 'o',
		'ᴘ' => 'p',
		'ǫ' => 'q',
		'ʀ' => 'r',
		's' => 's',
		'ᴛ' => 't',
		'ᴜ' => 'u',
		'ᴠ' => 'v',
		'ᴡ' => 'w',
		'ʏ' => 'y',
		'ᴢ' => 'z',
		'０' => '0', // Fullwidth
		'１' => '1',
		'２' => '2',
		'３' => '3',
		'４' => '4',
		'５' => '5',
		'６' => '6',
		'７' => '7',
		'８' => '8',
		'９' => '9',
	];

	/**
	 * Calculate Shannon entropy of a string
	 * High entropy (>4.5) suggests random/bot-generated strings
	 *
	 * @param string $string Input string
	 * @return float Entropy value (0-8 for ASCII)
	 */
	public static function calculate_entropy( $string ) {
		if ( empty( $string ) ) {
			return 0;
		}

		$string      = strtolower( $string );
		$length      = strlen( $string );
		$frequencies = [];

		// Count character frequencies
		for ( $i = 0; $i < $length; $i++ ) {
			$char = $string[ $i ];
			if ( ! isset( $frequencies[ $char ] ) ) {
				$frequencies[ $char ] = 0;
			}
			++$frequencies[ $char ];
		}

		// Calculate entropy
		$entropy = 0;
		foreach ( $frequencies as $count ) {
			$probability = $count / $length;
			$entropy    -= $probability * log( $probability, 2 );
		}

		return round( $entropy, 2 );
	}

	/**
	 * Get entropy-based risk score
	 *
	 * @param string $username Username to analyze
	 * @return array ['score' => int, 'entropy' => float, 'reason' => string|null]
	 */
	public static function get_entropy_score( $username ) {
		$entropy = self::calculate_entropy( $username );
		$result  = [
			'score'   => 0,
			'entropy' => $entropy,
			'reason'  => null,
		];

		// Normal usernames have entropy between 2.5 and 4.0
		// Random strings typically have entropy > 4.5

		if ( $entropy > 4.5 && strlen( $username ) >= 8 ) {
			$result['score']  = 25;
			$result['reason'] = sprintf( 'High entropy username (%.2f)', $entropy );
		} elseif ( $entropy < 1.5 && strlen( $username ) >= 6 ) {
			// Very low entropy might indicate repetitive patterns
			$result['score']  = 15;
			$result['reason'] = sprintf( 'Repetitive username pattern (%.2f entropy)', $entropy );
		}

		return $result;
	}

	/**
	 * Check for Unicode homoglyphs in username
	 *
	 * @param string $username Username to check
	 * @return array ['has_homoglyphs' => bool, 'score' => int, 'converted' => string]
	 */
	public static function check_homoglyphs( $username ) {
		$result = [
			'has_homoglyphs' => false,
			'score'          => 0,
			'converted'      => $username,
			'reason'         => null,
		];

		$converted        = $username;
		$found_homoglyphs = [];

		foreach ( self::$homoglyphs as $homoglyph => $ascii ) {
			// strpos() is sufficient for an exact UTF-8 byte sequence and keeps the
			// plugin working when the optional mbstring extension is unavailable.
			if ( strpos( $username, $homoglyph ) !== false ) {
				$found_homoglyphs[] = $homoglyph;
				$converted          = str_replace( $homoglyph, $ascii, $converted );
			}
		}

		if ( ! empty( $found_homoglyphs ) ) {
			$result['has_homoglyphs'] = true;
			$result['score']          = 40;
			$result['converted']      = $converted;
			$result['reason']         = 'Unicode homoglyphs detected (spoofing attempt)';
		}

		return $result;
	}

	/**
	 * Check email TLD against extended suspicious list
	 *
	 * @param string $email Email address
	 * @return array ['is_suspicious' => bool, 'score' => int, 'tld' => string]
	 */
	public static function check_suspicious_tld( $email ) {
		$result = [
			'is_suspicious' => false,
			'score'         => 0,
			'tld'           => '',
			'reason'        => null,
		];

		$domain = SpamDetective_Utils::get_email_domain( $email );
		if ( empty( $domain ) ) {
			return $result;
		}

		// Extract TLD
		$parts         = explode( '.', $domain );
		$tld           = '.' . end( $parts );
		$result['tld'] = $tld;

		if ( in_array( $tld, self::$suspicious_tlds ) ) {
			$result['is_suspicious'] = true;
			$result['score']         = 20;
			$result['reason']        = sprintf( 'Suspicious TLD (%s)', $tld );
		}

		return $result;
	}

	/**
	 * Find similar usernames using Levenshtein distance
	 *
	 * @param string $username Target username
	 * @param int $threshold Maximum edit distance (default: 2)
	 * @return array ['similar_count' => int, 'similar_usernames' => array, 'score' => int]
	 */
	public static function find_similar_usernames( $username, $threshold = 2 ) {
		global $wpdb;

		$result = [
			'similar_count'     => 0,
			'similar_usernames' => [],
			'score'             => 0,
			'reason'            => null,
		];

		$username_lower = strtolower( $username );

		// Get users with similar length usernames (optimization)
		$min_len = max( 1, strlen( $username ) - $threshold );
		$max_len = strlen( $username ) + $threshold;

		$potential_matches = $wpdb->get_col(
			$wpdb->prepare(
				"SELECT user_login FROM {$wpdb->users}
       WHERE CHAR_LENGTH(user_login) BETWEEN %d AND %d
       AND user_login != %s
       LIMIT 500",
				$min_len,
				$max_len,
				$username
			)
		);

		$similar = [];
		foreach ( $potential_matches as $match ) {
			$distance = levenshtein( strtolower( $match ), $username_lower );
			if ( $distance <= $threshold && $distance > 0 ) {
				$similar[] = $match;
			}
		}

		$result['similar_count']     = count( $similar );
		$result['similar_usernames'] = array_slice( $similar, 0, 10 ); // Limit display

		if ( $result['similar_count'] >= 5 ) {
			$result['score']  = 25;
			$result['reason'] = sprintf( 'Part of username cluster (%d similar)', $result['similar_count'] );
		} elseif ( $result['similar_count'] >= 3 ) {
			$result['score']  = 15;
			$result['reason'] = sprintf( 'Similar to %d other usernames', $result['similar_count'] );
		}

		return $result;
	}

	/**
	 * Track and analyze registration velocity by IP
	 *
	 * @param string $ip IP address
	 * @param string $registration_time Registration timestamp
	 * @return array ['registrations_24h' => int, 'score' => int]
	 */
	public static function check_ip_registration_velocity( $ip, $registration_time = null ) {
		global $wpdb;

		$result = [
			'registrations_24h' => 0,
			'registrations_1h'  => 0,
			'score'             => 0,
			'reason'            => null,
		];

		if ( empty( $ip ) || $ip === '127.0.0.1' || $ip === '::1' ) {
			return $result;
		}

		// Check if we're storing registration IPs
		if ( ! SpamDetective_Utils::is_feature_enabled( 'track_registration_ip' ) ) {
			return $result;
		}

		$reg_time = $registration_time ? strtotime( $registration_time ) : time();

		// Get registrations from same IP in last 24 hours
		$registrations = $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COUNT(*) FROM {$wpdb->usermeta}
       WHERE meta_key = 'spam_detective_registration_ip'
       AND meta_value = %s",
				$ip
			)
		);

		$result['registrations_24h'] = intval( $registrations );

		// Score based on registration count
		if ( $result['registrations_24h'] >= 10 ) {
			$result['score']  = 40;
			$result['reason'] = sprintf( 'High registration velocity (%d from same IP)', $result['registrations_24h'] );
		} elseif ( $result['registrations_24h'] >= 5 ) {
			$result['score']  = 25;
			$result['reason'] = sprintf( 'Multiple registrations from IP (%d)', $result['registrations_24h'] );
		} elseif ( $result['registrations_24h'] >= 3 ) {
			$result['score']  = 15;
			$result['reason'] = sprintf( 'Several registrations from IP (%d)', $result['registrations_24h'] );
		}

		return $result;
	}

	/**
	 * Store registration IP for new users
	 *
	 * @param int $user_id User ID
	 * @param string|null $ip IP address (defaults to current request IP)
	 */
	public static function store_registration_ip( $user_id, $ip = null ) {
		if ( ! SpamDetective_Utils::is_feature_enabled( 'track_registration_ip' ) ) {
			return;
		}

		if ( $ip === null ) {
			$ip = self::get_client_ip();
		}

		if ( $ip && $ip !== '127.0.0.1' && $ip !== '::1' ) {
			update_user_meta( $user_id, 'spam_detective_registration_ip', $ip );
			update_user_meta( $user_id, 'spam_detective_registration_time', current_time( 'mysql' ) );
		}
	}

	/**
	 * Cloudflare edge ranges (https://www.cloudflare.com/ips/).
	 */
	const CLOUDFLARE_RANGES = [
		'173.245.48.0/20',
		'103.21.244.0/22',
		'103.22.200.0/22',
		'103.31.4.0/22',
		'141.101.64.0/18',
		'108.162.192.0/18',
		'190.93.240.0/20',
		'188.114.96.0/20',
		'197.234.240.0/22',
		'198.41.128.0/17',
		'162.158.0.0/15',
		'104.16.0.0/13',
		'104.24.0.0/14',
		'172.64.0.0/13',
		'131.0.72.0/22',
		'2400:cb00::/32',
		'2606:4700::/32',
		'2803:f800::/32',
		'2405:b500::/32',
		'2405:8100::/32',
		'2a06:98c0::/29',
		'2c0f:f248::/32',
	];

	/**
	 * Get client IP address
	 *
	 * The address of the connection (REMOTE_ADDR) is the only one a visitor cannot
	 * forge. Forwarding headers are read only when that connection comes from a
	 * proxy we trust: Cloudflare for CF-Connecting-IP, and a private or loopback
	 * address (a reverse proxy on the same host or network) for X-Forwarded-For
	 * and X-Real-IP. Other proxies can be added with the
	 * `spam_detective_trusted_proxies` filter (IP addresses or CIDR ranges).
	 *
	 * @return string|null IP address
	 */
	public static function get_client_ip() {
		$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? self::valid_ip( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : null; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- validated with FILTER_VALIDATE_IP.
		if ( null === $remote ) {
			return null;
		}

		/**
		 * Filters the proxies whose forwarding headers are trusted.
		 *
		 * @param string[] $proxies IP addresses or CIDR ranges.
		 */
		$extra = (array) apply_filters( 'spam_detective_trusted_proxies', [] );

		if ( ! empty( $_SERVER['HTTP_CF_CONNECTING_IP'] ) && self::ip_in_ranges( $remote, array_merge( self::CLOUDFLARE_RANGES, $extra ) ) ) {
			$ip = self::valid_ip( wp_unslash( $_SERVER['HTTP_CF_CONNECTING_IP'] ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- validated with FILTER_VALIDATE_IP.
			if ( null !== $ip ) {
				return $ip;
			}
		}

		if ( ! self::is_trusted_proxy( $remote, $extra ) ) {
			return $remote;
		}

		if ( ! empty( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) {
			// Walk from the closest hop back and stop at the first address that is not one of our proxies:
			// anything to the left of it was written by the client and could be forged.
			$hops = array_reverse( array_map( 'trim', explode( ',', wp_unslash( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- each hop is validated with FILTER_VALIDATE_IP.
			foreach ( $hops as $hop ) {
				$ip = self::valid_ip( $hop );
				if ( null === $ip ) {
					break;
				}
				if ( ! self::is_trusted_proxy( $ip, $extra ) ) {
					return $ip;
				}
			}
		}

		if ( ! empty( $_SERVER['HTTP_X_REAL_IP'] ) ) {
			$ip = self::valid_ip( wp_unslash( $_SERVER['HTTP_X_REAL_IP'] ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- validated with FILTER_VALIDATE_IP.
			if ( null !== $ip ) {
				return $ip;
			}
		}

		return $remote;
	}

	/**
	 * Return the value when it is a valid IP address.
	 *
	 * @param mixed $value Raw value.
	 * @return string|null
	 */
	private static function valid_ip( $value ) {
		if ( ! is_string( $value ) ) {
			return null;
		}
		$value = trim( $value );
		return false !== filter_var( $value, FILTER_VALIDATE_IP ) ? $value : null;
	}

	/**
	 * Whether the address is a proxy whose forwarding headers we trust.
	 *
	 * @param string   $ip    IP address.
	 * @param string[] $extra Proxies added through the filter.
	 * @return bool
	 */
	private static function is_trusted_proxy( $ip, $extra ) {
		$is_public = false !== filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE );
		return ! $is_public || self::ip_in_ranges( $ip, $extra );
	}

	/**
	 * Whether the address is in one of the ranges.
	 *
	 * @param string   $ip     IP address.
	 * @param string[] $ranges IP addresses or CIDR ranges.
	 * @return bool
	 */
	public static function ip_in_ranges( $ip, $ranges ) {
		$packed = inet_pton( $ip );
		if ( false === $packed ) {
			return false;
		}
		foreach ( $ranges as $range ) {
			$parts  = explode( '/', (string) $range, 2 );
			$subnet = inet_pton( trim( $parts[0] ) );
			if ( false === $subnet || strlen( $subnet ) !== strlen( $packed ) ) {
				continue;
			}
			$max  = strlen( $packed ) * 8;
			$bits = isset( $parts[1] ) ? max( 0, min( $max, (int) $parts[1] ) ) : $max;
			$full = intdiv( $bits, 8 );
			if ( substr( $packed, 0, $full ) !== substr( $subnet, 0, $full ) ) {
				continue;
			}
			$rest = $bits % 8;
			if ( 0 === $rest ) {
				return true;
			}
			$mask = ( 0xff << ( 8 - $rest ) ) & 0xff;
			if ( ( ord( $packed[ $full ] ) & $mask ) === ( ord( $subnet[ $full ] ) & $mask ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Analyze username for keyboard walk patterns
	 * Common in bot registrations: qwerty, asdfgh, zxcvbn
	 *
	 * @param string $username Username to check
	 * @return array ['has_pattern' => bool, 'score' => int]
	 */
	public static function check_keyboard_patterns( $username ) {
		$result = [
			'has_pattern' => false,
			'score'       => 0,
			'reason'      => null,
		];

		$patterns = [
			'qwerty',
			'qwertz',
			'azerty',
			'asdfgh',
			'asdf',
			'zxcvbn',
			'123456',
			'12345',
			'1234',
			'abcdef',
			'abcd',
			'password',
			'pass123',
			'admin',
			'qazwsx',
			'wsxedc',
		];

		$username_lower = strtolower( $username );

		foreach ( $patterns as $pattern ) {
			if ( strpos( $username_lower, $pattern ) !== false ) {
				$result['has_pattern'] = true;
				$result['score']       = 20;
				$result['reason']      = 'Keyboard pattern in username';
				break;
			}
		}

		return $result;
	}

	/**
	 * Run all advanced analysis on a user
	 *
	 * @param object $user WordPress user object
	 * @return array Combined results
	 */
	public static function run_all_analysis( $user ) {
		$results = [
			'entropy'           => null,
			'homoglyphs'        => null,
			'tld_check'         => null,
			'similar_usernames' => null,
			'ip_velocity'       => null,
			'keyboard_patterns' => null,
			'total_score'       => 0,
			'reasons'           => [],
		];

		// Entropy analysis
		$entropy            = self::get_entropy_score( $user->user_login );
		$results['entropy'] = $entropy;
		if ( $entropy['score'] > 0 ) {
			$results['total_score'] += $entropy['score'];
			$results['reasons'][]    = $entropy['reason'];
		}

		// Homoglyph check
		$homoglyphs            = self::check_homoglyphs( $user->user_login );
		$results['homoglyphs'] = $homoglyphs;
		if ( $homoglyphs['score'] > 0 ) {
			$results['total_score'] += $homoglyphs['score'];
			$results['reasons'][]    = $homoglyphs['reason'];
		}

		// TLD check
		$tld                  = self::check_suspicious_tld( $user->user_email );
		$results['tld_check'] = $tld;
		if ( $tld['score'] > 0 ) {
			$results['total_score'] += $tld['score'];
			$results['reasons'][]    = $tld['reason'];
		}

		// Keyboard patterns
		$keyboard                     = self::check_keyboard_patterns( $user->user_login );
		$results['keyboard_patterns'] = $keyboard;
		if ( $keyboard['score'] > 0 ) {
			$results['total_score'] += $keyboard['score'];
			$results['reasons'][]    = $keyboard['reason'];
		}

		// Similar usernames (can be resource intensive)
		if ( SpamDetective_Utils::is_feature_enabled( 'enable_similarity_check' ) ) {
			$similar                      = self::find_similar_usernames( $user->user_login );
			$results['similar_usernames'] = $similar;
			if ( $similar['score'] > 0 ) {
				$results['total_score'] += $similar['score'];
				$results['reasons'][]    = $similar['reason'];
			}
		}

		// IP velocity check
		$registration_ip = get_user_meta( $user->ID, 'spam_detective_registration_ip', true );
		if ( $registration_ip ) {
			$ip_velocity            = self::check_ip_registration_velocity( $registration_ip, $user->user_registered );
			$results['ip_velocity'] = $ip_velocity;
			if ( $ip_velocity['score'] > 0 ) {
				$results['total_score'] += $ip_velocity['score'];
				$results['reasons'][]    = $ip_velocity['reason'];
			}
		}

		return $results;
	}

	/**
	 * Get list of suspicious TLDs
	 *
	 * @return array
	 */
	public static function get_suspicious_tlds() {
		return self::$suspicious_tlds;
	}
}

// Hook to store registration IP for new users
add_action(
	'user_register',
	function ( $user_id ) {
		SpamDetective_AdvancedAnalysis::store_registration_ip( $user_id );
	},
	10,
	1
);
