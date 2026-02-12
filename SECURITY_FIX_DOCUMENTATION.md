# Security Fix: CWE-20 Missing Input Validation

## Overview

This document describes the comprehensive security fix implemented to address **CWE-20: Improper Input Validation** in the Scala Blackjack Actor application. The vulnerability was classified as **HIGH SEVERITY** due to the potential for various attack vectors including injection attacks, economic manipulation, and system compromise.

## Vulnerability Details

### Original Security Issues

1. **No Input Validation**: Actor message handlers processed user-controlled data without any validation
2. **Multiple Attack Vectors**:
   - Username injection (XSS, SQL injection, command injection)
   - Economic manipulation (negative bets, integer overflow)
   - Card injection (invalid cards, duplicate cards)
   - State manipulation (corrupted game state)
   - Resource exhaustion (oversized inputs)
   - Impersonation (no authentication/authorization)

### Affected Components

- `Client.scala` - All message handlers in `messageStarted()` behavior
- `Server.scala` - `JoinChat` and `Leave` message handlers
- Actor messages: `StartJoin`, `GiveCard`, `ReceiveCard`, `UpdateBet`, `UpdateBetReceive`, `UpdateBalAndBetReceive`

## Security Fix Implementation

### 1. Centralized Validation Framework

#### ValidationUtils.scala
```scala
package blackjack.validation

object ValidationUtils {
  // Validation limits and constraints
  object Limits {
    val USERNAME_MIN_LENGTH: Int = 1
    val USERNAME_MAX_LENGTH: Int = 50
    val MESSAGE_MAX_LENGTH: Int = 1000
    val BET_MIN_AMOUNT: Int = 1
    val BET_MAX_AMOUNT: Int = 1_000_000
    val CARD_POSITION_MIN: Int = 1
    val CARD_POSITION_MAX: Int = 52
  }
  
  // Valid card values
  val VALID_RANKS: Set[String] = Set("A", "2", "3", "4", "5", "6", "7", "8", "9", "10", "J", "Q", "K")
  val VALID_SUITS: Set[String] = Set("clubs", "diamonds", "hearts", "spades")
  
  // Comprehensive validation functions...
}
```

**Key Features:**
- **Structured Error Types**: Sealed trait hierarchy for comprehensive error handling
- **Security-First Design**: Validation limits designed to prevent specific attacks
- **Logging Integration**: Security events logged for monitoring and alerting
- **Pure Functions**: Testable validation logic with `Either[ValidationError, T]` return types

### 2. Username Validation

Addresses **injection attacks** and **resource exhaustion**:

```scala
def validateUsername(name: String): ValidationResult[String] = {
  if (name == null) {
    invalid(ValidationError.NullField("username"))
  } else {
    val trimmed = name.trim
    if (trimmed.isEmpty) {
      invalid(ValidationError.EmptyField("username"))
    } else if (trimmed.length > Limits.USERNAME_MAX_LENGTH) {
      invalid(ValidationError.TooLong("username", Limits.USERNAME_MAX_LENGTH, trimmed.length))
    } else if (!USERNAME_PATTERN.matches(trimmed)) {
      invalid(ValidationError.InvalidFormat("username", "alphanumeric, underscore, or dash"))
    } else {
      valid(trimmed)
    }
  }
}
```

**Security Benefits:**
- **XSS Prevention**: Only alphanumeric, underscore, dash allowed
- **SQL Injection Prevention**: No special characters that could escape SQL contexts
- **Command Injection Prevention**: No shell metacharacters allowed
- **Resource Exhaustion Prevention**: Length limits prevent memory exhaustion
- **Log Injection Prevention**: Character restrictions prevent log forging

### 3. Card Validation

Prevents **game state manipulation** and **card injection attacks**:

```scala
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
```

**Security Benefits:**
- **Game Integrity**: Only valid playing cards accepted
- **Cheating Prevention**: Invalid or non-existent cards rejected
- **State Consistency**: Normalized card values ensure consistent game state
- **Attack Detection**: Invalid card attempts logged as security events

### 4. Bet Amount Validation

Prevents **economic manipulation** and **integer overflow attacks**:

```scala
def validateBetAmount(amount: Int): ValidationResult[Int] = {
  if (amount < Limits.BET_MIN_AMOUNT) {
    if (amount < 0) {
      invalid(ValidationError.NegativeValue("betAmount", amount))
    } else {
      invalid(ValidationError.OutOfRange("betAmount", Limits.BET_MIN_AMOUNT, Limits.BET_MAX_AMOUNT, amount))
    }
  } else if (amount > Limits.BET_MAX_AMOUNT) {
    invalid(ValidationError.OutOfRange("betAmount", Limits.BET_MIN_AMOUNT, Limits.BET_MAX_AMOUNT, amount))
  } else {
    valid(amount)
  }
}
```

**Security Benefits:**
- **Economic Integrity**: Prevents negative bets that could manipulate game economics
- **Overflow Prevention**: Upper limits prevent integer overflow attacks
- **Fraud Prevention**: Reasonable betting limits prevent unrealistic transactions
- **Attack Detection**: Malicious betting attempts logged for investigation

### 5. String Sanitization

Defense-in-depth against **injection attacks**:

```scala
def sanitizeString(input: String): String = {
  if (input == null) return ""
  
  input
    .replace("&", "&amp;")
    .replace("<", "&lt;")
    .replace(">", "&gt;")
    .replace("\"", "&quot;")
    .replace("'", "&#x27;")
    .replace("/", "&#x2F;")
    .replace("\u0000", "") // Remove null bytes
}
```

**Security Benefits:**
- **XSS Prevention**: HTML special characters escaped
- **Null Byte Attack Prevention**: Null bytes removed
- **Defense in Depth**: Additional protection layer for string processing

## Integration Points

### Client.scala Message Handlers

Each critical message handler now includes comprehensive validation:

```scala
case StartJoin(name) =>
  ValidationUtils.validateUsername(name) match {
    case Right(validatedName) =>
      nameOpt = Option(validatedName)
      remoteOpt.foreach(_ ! Server.JoinChat(validatedName, context.self))
      Behaviors.same
      
    case Left(error) =>
      ValidationUtils.logValidationFailure(error, s"StartJoin attempt from ${context.self.path}")
      Behaviors.same // Reject invalid input
  }
```

### Server.scala Integration

Server-side validation with duplicate checking and rate limiting considerations:

```scala
case JoinChat(name, from) =>
  val nameValidation = ValidationUtils.validateUsername(name)
  val refValidation = ValidationUtils.validateActorRef(from, "clientRef")
  
  (nameValidation, refValidation) match {
    case (Right(validatedName), Right(validatedRef)) =>
      val existingNames = members.map(_.name.toLowerCase).toSet
      if (existingNames.contains(validatedName.toLowerCase)) {
        ValidationUtils.logSecurityEvent("DUPLICATE_JOIN_ATTEMPT", s"User $validatedName already exists")
        Behaviors.same // Silent rejection to prevent username enumeration
      } else {
        members += model.User(validatedName, validatedRef)
        validatedRef ! Client.Joined(members.toList.filter(y => ! unreachables.contains(y.ref.path.address)))
        Behaviors.same
      }
      
    case (Left(nameError), _) =>
      ValidationUtils.logValidationFailure(nameError, s"JoinChat name from ${from.path}")
      Behaviors.same // Reject invalid input
  }
```

## Security Event Logging

All validation failures generate structured security logs:

```scala
def logValidationFailure(error: ValidationError, context: String): Unit = {
  val sanitizedContext = removeNonPrintable(context).take(200)
  logger.warn(s"SECURITY: Validation failed - ${error.logMessage} | Context: $sanitizedContext")
}

def logSecurityEvent(eventType: String, details: String): Unit = {
  val sanitizedDetails = removeNonPrintable(details).take(500)
  logger.warn(s"SECURITY_EVENT: $eventType | $sanitizedDetails")
}
```

**Logged Security Events:**
- `INVALID_CARD_DATA` - Malicious card data detected
- `CARD_INJECTION_ATTEMPT` - Invalid card received
- `NEGATIVE_BET_ATTEMPT` - Attempted negative betting
- `EXCESSIVE_BET_ATTEMPT` - Attempted excessive betting
- `DUPLICATE_JOIN_ATTEMPT` - Duplicate username attempts
- `MALICIOUS_USERNAME` - Username with invalid characters
- `OVERSIZED_USERNAME` - Username exceeding length limits

## Testing and Verification

### Validation Test Suite

Comprehensive test coverage for all validation scenarios:

```scala
// src/test/scala/blackjack/validation/ValidationTest.scala
object ValidationTest {
  def main(args: Array[String]): Unit = {
    testUsernameValidation()  // Tests XSS, SQL injection, length limits
    testCardValidation()      // Tests invalid cards, positions
    testBetValidation()       // Tests negative bets, overflow attempts
    testStringSanitization()  // Tests HTML escaping, null byte removal
  }
}
```

### Attack Scenario Testing

The validation has been designed to prevent these specific attack scenarios:

1. **XSS Attack**: `<script>alert('xss')</script>` → Rejected by username validation
2. **SQL Injection**: `user'; DROP TABLE users;--` → Rejected by username validation
3. **Economic Manipulation**: Negative bet amounts → Rejected by bet validation
4. **Card Injection**: Invalid cards like rank "11" → Rejected by card validation
5. **Resource Exhaustion**: 1000-character usernames → Rejected by length validation
6. **Log Injection**: Usernames with newlines → Rejected by character validation

## Performance Impact

The validation adds minimal overhead:
- **O(1) Operations**: Most validations are simple bounds checks
- **O(1) Lookups**: Card validation uses HashSet for constant-time lookup
- **Minimal Allocations**: Validation reuses immutable sets and pre-compiled regex
- **Early Termination**: Validation fails fast on first invalid condition

## Compliance and Standards

This implementation addresses:
- **CWE-20**: Improper Input Validation
- **OWASP Top 10**: A03:2021 – Injection
- **OWASP ASVS**: V5.1 Input Validation Requirements
- **Defense in Depth**: Multiple validation layers
- **Fail Secure**: Invalid input rejected, not processed

## Maintenance and Updates

### Adding New Validation Rules

1. Add validation function to `ValidationUtils`
2. Add corresponding error type to `ValidationError`
3. Update message handlers to use new validation
4. Add test cases to `ValidationTest`
5. Update security event logging if needed

### Monitoring Recommendations

Monitor these log patterns for security incidents:
- `SECURITY_EVENT:` - All security events
- `NEGATIVE_BET_` - Economic manipulation attempts
- `INVALID_CARD_` - Game integrity attacks
- `MALICIOUS_USERNAME` - Identity-based attacks

## Future Enhancements

1. **Rate Limiting**: Add rate limiting for validation failures per client
2. **Authentication**: Add proper authentication mechanisms
3. **Authorization**: Implement role-based access control
4. **Audit Trail**: Enhanced audit logging for compliance
5. **Input Fuzzing**: Automated fuzzing test suite
6. **Metrics**: Performance metrics for validation operations

## Conclusion

This comprehensive security fix addresses the root cause of CWE-20 by implementing:
- **Comprehensive Input Validation**: All user inputs validated before processing
- **Defense in Depth**: Multiple layers of protection
- **Security Event Logging**: Full audit trail for security incidents
- **Attack Prevention**: Specific protections against identified attack vectors
- **Maintainable Design**: Clean, testable validation framework

The implementation follows security best practices and provides a robust foundation for secure Actor message processing in the Blackjack application.