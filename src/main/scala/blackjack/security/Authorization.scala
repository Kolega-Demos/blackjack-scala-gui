package blackjack.security

import blackjack.model.User
import scalafx.collections.ObservableHashSet

/**
 * Authorization utilities for validating user actions in the Blackjack game.
 * 
 * Addresses CWE-639: Insecure Direct Object Reference by ensuring only 
 * legitimate players in the game room can perform actions.
 * 
 * Security Design:
 * - Validates User objects against the authorized room list
 * - Prevents actions by players not in the current game
 * - Provides comprehensive audit logging
 */
object Authorization {
  
  /**
   * Validates that the claimed user is in the authorized room list.
   * 
   * @param claimedUser The User object provided in the message
   * @param authorizedUsers The room list containing legitimate players
   * @return true if the user is authorized, false otherwise
   */
  def isAuthorizedUser(claimedUser: User, authorizedUsers: ObservableHashSet[User]): Boolean = {
    val authorized = authorizedUsers.contains(claimedUser)
    
    if (!authorized) {
      // Log security violation for monitoring
      println(s"[SECURITY] Authorization failure - " +
        s"User '${claimedUser.name}' is not in the authorized room list. " +
        s"Potential IDOR attack attempt.")
    }
    
    authorized
  }
  
  /**
   * Validates user identity and performs basic security checks.
   * 
   * @param user The User object to validate
   * @return true if user passes basic security checks
   */
  def isValidUser(user: User): Boolean = {
    if (user.name == null || user.name.trim.isEmpty) {
      println(s"[SECURITY] Invalid user - empty or null name")
      return false
    }
    
    if (user.ref == null) {
      println(s"[SECURITY] Invalid user - null ActorRef for user '${user.name}'")
      return false
    }
    
    true
  }
  
  /**
   * Comprehensive user validation including authorization and input validation.
   * 
   * @param user The User object to validate
   * @param authorizedUsers The room list containing legitimate players
   * @return true if user is valid and authorized
   */
  def validateUserAction(user: User, authorizedUsers: ObservableHashSet[User]): Boolean = {
    if (!isValidUser(user)) {
      return false
    }
    
    if (!isAuthorizedUser(user, authorizedUsers)) {
      return false
    }
    
    true
  }
}