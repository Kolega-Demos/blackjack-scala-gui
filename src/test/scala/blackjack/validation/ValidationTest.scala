package blackjack.validation

/**
 * Basic test to verify validation logic works correctly.
 * This tests the security fixes for CWE-20: Missing Input Validation.
 */
object ValidationTest {
  
  def main(args: Array[String]): Unit = {
    println("=== Validation Test Suite ===")
    
    // Test username validation
    testUsernameValidation()
    
    // Test card validation
    testCardValidation()
    
    // Test bet validation
    testBetValidation()
    
    println("=== All validation tests passed! ===")
  }
  
  private def testUsernameValidation(): Unit = {
    println("\n--- Testing Username Validation ---")
    
    // Valid usernames
    assert(ValidationUtils.validateUsername("Alice").isRight, "Valid username should pass")
    assert(ValidationUtils.validateUsername("player_1").isRight, "Username with underscore should pass")
    assert(ValidationUtils.validateUsername("test-user").isRight, "Username with dash should pass")
    
    // Invalid usernames (security tests)
    assert(ValidationUtils.validateUsername("<script>alert('xss')</script>").isLeft, "XSS attempt should fail")
    assert(ValidationUtils.validateUsername("user'; DROP TABLE users;--").isLeft, "SQL injection attempt should fail")
    assert(ValidationUtils.validateUsername("").isLeft, "Empty username should fail")
    assert(ValidationUtils.validateUsername(null).isLeft, "Null username should fail")
    assert(ValidationUtils.validateUsername("a" * 100).isLeft, "Overly long username should fail")
    
    // Trimming test
    ValidationUtils.validateUsername("  Alice  ") match {
      case Right(trimmed) => assert(trimmed == "Alice", "Username should be trimmed")
      case Left(_) => throw new AssertionError("Trimmed username should be valid")
    }
    
    println("✓ Username validation tests passed")
  }
  
  private def testCardValidation(): Unit = {
    println("\n--- Testing Card Validation ---")
    
    // Valid cards
    assert(ValidationUtils.validateCardRank("A").isRight, "Ace should be valid")
    assert(ValidationUtils.validateCardRank("K").isRight, "King should be valid")
    assert(ValidationUtils.validateCardRank("10").isRight, "Ten should be valid")
    
    assert(ValidationUtils.validateCardSuit("hearts").isRight, "Hearts should be valid")
    assert(ValidationUtils.validateCardSuit("CLUBS").isRight, "CLUBS (uppercase) should be valid")
    
    assert(ValidationUtils.validateCardPosition(1).isRight, "Position 1 should be valid")
    assert(ValidationUtils.validateCardPosition(52).isRight, "Position 52 should be valid")
    
    // Invalid cards (attack prevention)
    assert(ValidationUtils.validateCardRank("11").isLeft, "Invalid rank should fail")
    assert(ValidationUtils.validateCardRank("X").isLeft, "Invalid rank X should fail")
    assert(ValidationUtils.validateCardRank(null).isLeft, "Null rank should fail")
    
    assert(ValidationUtils.validateCardSuit("swords").isLeft, "Invalid suit should fail")
    assert(ValidationUtils.validateCardSuit(null).isLeft, "Null suit should fail")
    
    assert(ValidationUtils.validateCardPosition(0).isLeft, "Position 0 should fail")
    assert(ValidationUtils.validateCardPosition(100).isLeft, "Position 100 should fail")
    assert(ValidationUtils.validateCardPosition(-1).isLeft, "Negative position should fail")
    
    println("✓ Card validation tests passed")
  }
  
  private def testBetValidation(): Unit = {
    println("\n--- Testing Bet Validation ---")
    
    // Valid bets
    assert(ValidationUtils.validateBetAmount(1).isRight, "Minimum bet should be valid")
    assert(ValidationUtils.validateBetAmount(100).isRight, "Normal bet should be valid")
    assert(ValidationUtils.validateBetAmount(1000).isRight, "Large bet should be valid")
    
    // Invalid bets (economic manipulation prevention)
    assert(ValidationUtils.validateBetAmount(0).isLeft, "Zero bet should fail")
    assert(ValidationUtils.validateBetAmount(-1).isLeft, "Negative bet should fail")
    assert(ValidationUtils.validateBetAmount(-1000).isLeft, "Large negative bet should fail")
    assert(ValidationUtils.validateBetAmount(ValidationUtils.Limits.BET_MAX_AMOUNT + 1).isLeft, "Excessive bet should fail")
    
    println("✓ Bet validation tests passed")
  }
  
  private def testStringsanitization(): Unit = {
    println("\n--- Testing String Sanitization ---")
    
    val maliciousInput = "<script>alert('xss')</script>"
    val sanitized = ValidationUtils.sanitizeString(maliciousInput)
    assert(!sanitized.contains("<script>"), "Script tags should be escaped")
    assert(sanitized.contains("&lt;"), "< should be escaped to &lt;")
    assert(sanitized.contains("&gt;"), "< should be escaped to &gt;")
    
    // Test null byte removal
    val nullByteInput = "test\u0000malicious"
    val sanitizedNull = ValidationUtils.sanitizeString(nullByteInput)
    assert(!sanitizedNull.contains("\u0000"), "Null bytes should be removed")
    
    println("✓ String sanitization tests passed")
  }
  
  private def assert(condition: Boolean, message: String): Unit = {
    if (!condition) {
      throw new AssertionError(s"Assertion failed: $message")
    }
  }
}