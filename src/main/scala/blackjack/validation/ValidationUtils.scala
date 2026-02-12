package blackjack.validation

import akka.actor.typed.ActorRef
import org.slf4j.{Logger, LoggerFactory}

/**
 * Centralized input validation utilities for Actor messages.
 * Addresses CWE-20: Improper Input Validation
 * 
 * Design principles:
 * - Fail securely (reject invalid input, don't attempt to fix)
 * - Return structured errors for proper handling
 * - Log security events for monitoring
 * - Pure functions for testability
 */
object ValidationUtils {
  
  private val logger: Logger = LoggerFactory.getLogger(getClass)
  
  // ============================================================
  // CONFIGURATION CONSTANTS
  // Centralized for easy security policy updates
  // ============================================================
  
  object Limits {
    // Username constraints
    val USERNAME_MIN_LENGTH: Int = 1
    val USERNAME_MAX_LENGTH: Int = 50
    
    // Message content constraints  
    val MESSAGE_MAX_LENGTH: Int = 1000
    
    // Betting constraints
    val BET_MIN_AMOUNT: Int = 1
    val BET_MAX_AMOUNT: Int = 1_000_000  // Prevent overflow attacks
    
    // Card constraints
    val CARD_POSITION_MIN: Int = 1
    val CARD_POSITION_MAX: Int = 52  // Maximum cards in a deck
  }
  
  // Valid card values - immutable sets for O(1) lookup
  val VALID_RANKS: Set[String] = Set(
    "A", "2", "3", "4", "5", "6", "7", "8", "9", "10", "J", "Q", "K"
  )
  
  val VALID_SUITS: Set[String] = Set(
    "clubs", "diamonds", "hearts", "spades"
  )
  
  // Username pattern: alphanumeric, underscore, dash only
  // Prevents XSS, SQL injection, command injection
  private val USERNAME_PATTERN = "^[a-zA-Z0-9_-]+$".r
  
  // ============================================================
  // VALIDATION ERROR TYPES
  // Sealed trait for exhaustive pattern matching
  // ============================================================
  
  sealed trait ValidationError {
    def code: String
    def message: String
    def field: String
    
    // Safe error message for client (no internal details)
    def safeMessage: String = s"Invalid $field"
    
    // Detailed message for logging (includes specifics)
    def logMessage: String = s"[$code] $field: $message"
  }
  
  object ValidationError {
    
    case class EmptyField(field: String) extends ValidationError {
      val code = "EMPTY_FIELD"
      val message = "Field cannot be empty"
    }
    
    case class NullField(field: String) extends ValidationError {
      val code = "NULL_FIELD"
      val message = "Field cannot be null"
    }
    
    case class TooShort(field: String, minLength: Int, actualLength: Int) extends ValidationError {
      val code = "TOO_SHORT"
      val message = s"Must be at least $minLength characters (was $actualLength)"
    }
    
    case class TooLong(field: String, maxLength: Int, actualLength: Int) extends ValidationError {
      val code = "TOO_LONG"
      val message = s"Must be at most $maxLength characters (was $actualLength)"
    }
    
    case class InvalidFormat(field: String, pattern: String) extends ValidationError {
      val code = "INVALID_FORMAT"
      val message = s"Must match pattern: $pattern"
    }
    
    case class InvalidValue(field: String, value: String, allowedValues: Set[String]) extends ValidationError {
      val code = "INVALID_VALUE"
      val message = s"Value not in allowed set"
      override def logMessage: String = s"[$code] $field: Invalid value '$value', allowed: ${allowedValues.mkString(", ")}"
    }
    
    case class OutOfRange(field: String, min: Long, max: Long, actual: Long) extends ValidationError {
      val code = "OUT_OF_RANGE"
      val message = s"Must be between $min and $max (was $actual)"
    }
    
    case class NegativeValue(field: String, actual: Long) extends ValidationError {
      val code = "NEGATIVE_VALUE"
      val message = s"Must be non-negative (was $actual)"
    }
    
    case class InvalidReference(field: String) extends ValidationError {
      val code = "INVALID_REF"
      val message = "Invalid actor reference"
    }
    
    case class DuplicateValue(field: String, value: String) extends ValidationError {
      val code = "DUPLICATE"
      val message = s"Value already exists"
      override def logMessage: String = s"[$code] $field: Duplicate value '$value'"
    }
  }
  
  // ============================================================
  // VALIDATION RESULT TYPE
  // Right-biased Either for monadic composition
  // ============================================================
  
  type ValidationResult[T] = Either[ValidationError, T]
  
  // Convenience methods for creating results
  def valid[T](value: T): ValidationResult[T] = Right(value)
  def invalid[T](error: ValidationError): ValidationResult[T] = Left(error)
  
  // ============================================================
  // CORE VALIDATION FUNCTIONS
  // Pure functions, easily testable
  // ============================================================
  
  /**
   * Validates a username for the Blackjack application.
   * 
   * Security requirements:
   * - Non-null and non-empty (prevent null pointer issues)
   * - Length bounded (prevent resource exhaustion)
   * - Alphanumeric + underscore/dash only (prevent injection)
   * 
   * @param name The username to validate
   * @return Either a ValidationError or the trimmed, validated username
   */
  def validateUsername(name: String): ValidationResult[String] = {
    if (name == null) {
      invalid(ValidationError.NullField("username"))
    } else {
      val trimmed = name.trim
      
      if (trimmed.isEmpty) {
        invalid(ValidationError.EmptyField("username"))
      } else if (trimmed.length < Limits.USERNAME_MIN_LENGTH) {
        invalid(ValidationError.TooShort("username", Limits.USERNAME_MIN_LENGTH, trimmed.length))
      } else if (trimmed.length > Limits.USERNAME_MAX_LENGTH) {
        invalid(ValidationError.TooLong("username", Limits.USERNAME_MAX_LENGTH, trimmed.length))
      } else if (!USERNAME_PATTERN.matches(trimmed)) {
        invalid(ValidationError.InvalidFormat("username", "alphanumeric, underscore, or dash"))
      } else {
        valid(trimmed)
      }
    }
  }
  
  /**
   * Validates message content for chat/communication.
   * 
   * Security requirements:
   * - Non-null (prevent null pointer issues)
   * - Length bounded (prevent resource exhaustion)
   * - Basic sanitization (XSS prevention for any web rendering)
   * 
   * @param content The message content to validate
   * @return Either a ValidationError or the sanitized content
   */
  def validateMessageContent(content: String): ValidationResult[String] = {
    if (content == null) {
      invalid(ValidationError.NullField("messageContent"))
    } else if (content.length > Limits.MESSAGE_MAX_LENGTH) {
      invalid(ValidationError.TooLong("messageContent", Limits.MESSAGE_MAX_LENGTH, content.length))
    } else {
      // Sanitize potentially dangerous characters
      // Note: Actual rendering layer should also sanitize, this is defense-in-depth
      val sanitized = sanitizeString(content)
      valid(sanitized)
    }
  }
  
  /**
   * Validates a card rank.
   * 
   * @param rank The card rank to validate
   * @return Either a ValidationError or the validated rank
   */
  def validateCardRank(rank: String): ValidationResult[String] = {
    if (rank == null) {
      invalid(ValidationError.NullField("cardRank"))
    } else {
      val normalized = rank.trim.toUpperCase
      if (VALID_RANKS.contains(normalized)) {
        valid(normalized)
      } else {
        invalid(ValidationError.InvalidValue("cardRank", rank, VALID_RANKS))
      }
    }
  }
  
  /**
   * Validates a card suit.
   * 
   * @param suit The card suit to validate
   * @return Either a ValidationError or the validated suit (lowercase)
   */
  def validateCardSuit(suit: String): ValidationResult[String] = {
    if (suit == null) {
      invalid(ValidationError.NullField("cardSuit"))
    } else {
      val normalized = suit.trim.toLowerCase
      if (VALID_SUITS.contains(normalized)) {
        valid(normalized)
      } else {
        invalid(ValidationError.InvalidValue("cardSuit", suit, VALID_SUITS))
      }
    }
  }
  
  /**
   * Validates a card position in a hand/deck.
   * 
   * @param position The position to validate
   * @return Either a ValidationError or the validated position
   */
  def validateCardPosition(position: Int): ValidationResult[Int] = {
    if (position < Limits.CARD_POSITION_MIN) {
      invalid(ValidationError.OutOfRange(
        "cardPosition", 
        Limits.CARD_POSITION_MIN, 
        Limits.CARD_POSITION_MAX, 
        position
      ))
    } else if (position > Limits.CARD_POSITION_MAX) {
      invalid(ValidationError.OutOfRange(
        "cardPosition", 
        Limits.CARD_POSITION_MIN, 
        Limits.CARD_POSITION_MAX, 
        position
      ))
    } else {
      valid(position)
    }
  }
  
  /**
   * Validates a bet amount.
   * 
   * Security requirements:
   * - Positive value (prevent economic manipulation)
   * - Bounded upper limit (prevent integer overflow attacks)
   * 
   * @param amount The bet amount to validate
   * @return Either a ValidationError or the validated amount
   */
  def validateBetAmount(amount: Int): ValidationResult[Int] = {
    if (amount < Limits.BET_MIN_AMOUNT) {
      if (amount < 0) {
        invalid(ValidationError.NegativeValue("betAmount", amount))
      } else {
        invalid(ValidationError.OutOfRange(
          "betAmount", 
          Limits.BET_MIN_AMOUNT, 
          Limits.BET_MAX_AMOUNT, 
          amount
        ))
      }
    } else if (amount > Limits.BET_MAX_AMOUNT) {
      invalid(ValidationError.OutOfRange(
        "betAmount", 
        Limits.BET_MIN_AMOUNT, 
        Limits.BET_MAX_AMOUNT, 
        amount
      ))
    } else {
      valid(amount)
    }
  }
  
  /**
   * Validates an ActorRef is not null.
   * 
   * @param ref The ActorRef to validate
   * @param fieldName Name of the field for error reporting
   * @return Either a ValidationError or the validated ref
   */
  def validateActorRef[T](ref: ActorRef[T], fieldName: String): ValidationResult[ActorRef[T]] = {
    if (ref == null) {
      invalid(ValidationError.InvalidReference(fieldName))
    } else {
      valid(ref)
    }
  }
  
  // ============================================================
  // SANITIZATION FUNCTIONS
  // ============================================================
  
  /**
   * Sanitizes a string by escaping potentially dangerous characters.
   * Provides defense-in-depth against XSS and injection attacks.
   * 
   * @param input The string to sanitize
   * @return The sanitized string
   */
  def sanitizeString(input: String): String = {
    if (input == null) return ""
    
    input
      .replace("&", "&amp;")
      .replace("<", "&lt;")
      .replace(">", "&gt;")
      .replace("\"", "&quot;")
      .replace("'", "&#x27;")
      .replace("/", "&#x2F;")
      // Remove null bytes (can cause issues in some systems)
      .replace("\u0000", "")
  }
  
  /**
   * Removes all non-printable characters from a string.
   * Useful for preventing log injection attacks.
   * 
   * @param input The string to clean
   * @return The cleaned string
   */
  def removeNonPrintable(input: String): String = {
    if (input == null) return ""
    input.filter(c => c >= 32 && c < 127 || c == '\n' || c == '\t')
  }
  
  // ============================================================
  // LOGGING UTILITIES
  // ============================================================
  
  /**
   * Logs a validation failure as a security event.
   * Sanitizes the input to prevent log injection.
   * 
   * @param error The validation error
   * @param context Additional context (e.g., actor path, message type)
   */
  def logValidationFailure(error: ValidationError, context: String): Unit = {
    val sanitizedContext = removeNonPrintable(context).take(200) // Limit context length
    logger.warn(s"SECURITY: Validation failed - ${error.logMessage} | Context: $sanitizedContext")
  }
  
  /**
   * Logs a security event for monitoring/alerting.
   * 
   * @param eventType Type of security event
   * @param details Additional details (will be sanitized)
   */
  def logSecurityEvent(eventType: String, details: String): Unit = {
    val sanitizedDetails = removeNonPrintable(details).take(500)
    logger.warn(s"SECURITY_EVENT: $eventType | $sanitizedDetails")
  }
}