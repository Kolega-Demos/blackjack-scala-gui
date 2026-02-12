package blackjack.model

import scalafx.beans.property.{BooleanProperty, StringProperty}

import scala.collection.mutable.ListBuffer

class Game(val isHost: Boolean,
           val roomList: ListBuffer[User],
           val localPlayer: User) {

  // General status
  var gameStatus: StringProperty = new StringProperty()
  var allPlayersConfirmedBet: BooleanProperty = BooleanProperty(false)
  var roundEnd: BooleanProperty = BooleanProperty(false)

  // Host to keep track
  val maxHandSize: Int = 5
  var usersWithAction = new ListBuffer[User]
  for (user <- roomList) usersWithAction += user
  var currentUser: Option[User] = None
  val dealer = new Dealer()
  val dummyCard = new Card("", "")

  // Initialise player positions
  var numOfPlayer: Int = roomList.size
  var playerLeft: Option[Player] = None
  var playerMiddle: Option[Player] = None
  var playerRight: Option[Player] = None
  setPlayerPosition()

  // ------------------------------
  // All clients will run this code
  // ------------------------------
  def roundStart(): Unit = {
    roundEnd.value = false
    println(s"game.roundStart: roomList: ${roomList}")
    for (user <- roomList) {
      getPlayer(user).get.newHand()
    }
  }

  def setPlayerPosition(): Unit = {
    val tmpList = new ListBuffer[User]()
    for (user <- roomList) tmpList += user

    //Middle Player
    tmpList -= localPlayer
    playerMiddle = Option(new Player(localPlayer))

    //Left Player
    if (tmpList.nonEmpty) {
      playerLeft = Option(new Player(tmpList.remove(0)))
    }
    //Right Player
    if (tmpList.nonEmpty) {
      playerRight = Option(new Player(tmpList.remove(0)))
    }
  }

  def getPlayerPosition(user: User): Int = {
    for (p <- playerMiddle) {
      if (p.user == user) {
        return 2
      }
    }
    for (p <- playerLeft) {
      if (p.user == user) {
        return 1
      }
    }
    for (p <- playerRight) {
      if (p.user == user) {
        return 3
      }
    }
    return 0
  }

  def getPlayer(user: User): Option[Player] = {
    try {
      if (playerMiddle.isDefined && playerMiddle.get.user == user) {
        return playerMiddle
      } else if (playerLeft.isDefined && playerLeft.get.user == user) {
        return playerLeft
      } else if (playerRight.isDefined && playerRight.get.user == user) {
        return playerRight
      } else {
        return None
      }
    } catch {
      case _: Exception =>
        println(s"[SECURITY] Exception while looking up player: ${user.name}")
        return None
    }
  }

  // -------------------------
  // Only host runs this code
  // -------------------------
  def playerConfirmBet(user: User): Unit = {
    // Security: Validate that user exists in this game
    val currentPlayerOpt = getPlayer(user)
    if (currentPlayerOpt.isEmpty) {
      println(s"[SECURITY] Attempt to confirm bet for non-existent user: ${user.name}")
      return
    }
    
    val currentPlayer = currentPlayerOpt.get
    if (currentPlayer.betConfirmed) {
      println(s"[SECURITY] Player ${user.name} attempted to confirm bet multiple times")
      return
    }
    
    currentPlayer.betConfirmed = true
    println(s"[GAME] Player ${user.name} confirmed bet of ${currentPlayer.betAmt}")

    // Check all player's bet confirmed status
    var allConfirmedBetCheck = true
    for (player <- roomList) {
      val playerOpt = getPlayer(player)
      if (playerOpt.isEmpty || !playerOpt.get.betConfirmed) {
        allConfirmedBetCheck = false
      }
    }
    allPlayersConfirmedBet.value = allConfirmedBetCheck
  }

  def getStartingCards: ListBuffer[CardMeta] = {
    val cardMetaList = new ListBuffer[CardMeta]() //isPlayer, User, Card, cardPosition
    var tempCard = dummyCard

    // First card for players
    for (user <- roomList) {
      tempCard = dealer.getCard
      getPlayer(user).get.addToHand(tempCard)
      cardMetaList += CardMeta(isPlayer = true, user, tempCard, 1)
    }
    // First card for dealer, hidden
    tempCard = dealer.getCard
    dealer.addToHand(tempCard)
    cardMetaList += CardMeta(isPlayer = false, localPlayer, dummyCard, 1)

    // Second card for players
    for (user <- roomList) {
      tempCard = dealer.getCard
      getPlayer(user).get.addToHand(tempCard)
      cardMetaList += CardMeta(isPlayer = true, user, tempCard, 2)
    }
    // Second card for dealer, visible
    tempCard = dealer.getCard
    dealer.addToHand(tempCard)
    cardMetaList += CardMeta(isPlayer = false, localPlayer, tempCard, 2)

    return cardMetaList
  }

  def getHandValue(hand : ListBuffer[Card]): Int = {
    var aceCount = 0
    var totalWithoutAces = 0
    val dict = Map("2" -> 2, "3" -> 3, "4" -> 4, "5" -> 5, "6" -> 6, "7" -> 7, "8" -> 8, "9" -> 9, "10" -> 10, "jack" -> 10, "queen" -> 10, "king" -> 10)

    for (card <- hand) {
      val rank = card.rank
      if (rank == "ace") {
        aceCount += 1
      } else {
        totalWithoutAces += dict(rank)
      }
    }

    // Return directly for fixed cases
    if (aceCount == 0) {
      return totalWithoutAces
    } else if (aceCount == 2 && hand.size == 2) {
      return 21
    }

    // Counting all possible combinations of aces
    val smallAce = 1
    var bigAce = 11
    if (hand.size > 2) {
      bigAce = 10
    }
    val aceCombination = new ListBuffer[Int]
    for (i <- 0 to aceCount) {
      val tmp = totalWithoutAces + ((i*smallAce) + (aceCount-i)*bigAce)
      if (tmp <= 21) {
        aceCombination += tmp
      }
    }

    if (aceCombination.isEmpty) {
      return totalWithoutAces + aceCount
    } else {
      return aceCombination.max
    }
  }

  def getCurrentUserTurn: Option[User] = {
    if (currentUser.isDefined) {
      return currentUser
    } else if (usersWithAction.nonEmpty) {
      currentUser = Option(usersWithAction.remove(0))
    }
    return currentUser
  }

  def playerHit(user: User): CardMeta = {
    // Security: Validate that user exists in this game
    val currentPlayerOpt = getPlayer(user)
    if (currentPlayerOpt.isEmpty) {
      println(s"[SECURITY] Attempt to hit for non-existent user: ${user.name}")
      // Return dummy card to avoid null pointer exceptions
      return CardMeta(isPlayer = true, user, dummyCard, 0)
    }
    
    // Security: Validate it's actually the user's turn
    if (currentUser.isEmpty || currentUser.get != user) {
      println(s"[SECURITY] Player ${user.name} attempted to hit out of turn")
      return CardMeta(isPlayer = true, user, dummyCard, 0)
    }
    
    val tempCard = dealer.getCard
    val currentPlayer = currentPlayerOpt.get
    currentPlayer.addToHand(tempCard)
    println(s"[GAME] Player ${user.name} hit and received ${tempCard}")

    // If player's hand is full or above 21, no more actions
    if (currentPlayer.hand.size == maxHandSize || getHandValue(currentPlayer.hand) >= 21) {
      currentUser = None
    }
    return CardMeta(isPlayer = true, user, tempCard, currentPlayer.hand.size)
  }

  def playerStand(user: User): Unit = {
    // Security: Validate that user exists in this game
    val currentPlayerOpt = getPlayer(user)
    if (currentPlayerOpt.isEmpty) {
      println(s"[SECURITY] Attempt to stand for non-existent user: ${user.name}")
      return
    }
    
    // Security: Validate it's actually the user's turn
    if (currentUser.isEmpty || currentUser.get != user) {
      println(s"[SECURITY] Player ${user.name} attempted to stand out of turn")
      return
    }
    
    println(s"[GAME] Player ${user.name} chose to stand")
    currentUser = None
  }

  def playerIncreaseBet(user: User): Int = {
    // Security: Validate that user exists in this game
    val currentUserOpt = getPlayer(user)
    if (currentUserOpt.isEmpty) {
      println(s"[SECURITY] Attempt to increase bet for non-existent user: ${user.name}")
      return -1 // Indicate failure
    }
    
    val currentUser = currentUserOpt.get
    currentUser.adjustBetAmt(50)
    println(s"[GAME] Player ${user.name} increased bet to ${currentUser.betAmt}")
    return currentUser.betAmt
  }

  def playerDecreaseBet(user: User): Int = {
    // Security: Validate that user exists in this game
    val currentUserOpt = getPlayer(user)
    if (currentUserOpt.isEmpty) {
      println(s"[SECURITY] Attempt to decrease bet for non-existent user: ${user.name}")
      return -1 // Indicate failure
    }
    
    val currentUser = currentUserOpt.get
    currentUser.adjustBetAmt(-50)
    println(s"[GAME] Player ${user.name} decreased bet to ${currentUser.betAmt}")
    return currentUser.betAmt
  }

  // Host clear everyone's hand, generate new usersWithAction, reset bet confirmed
  def prepareNewRound(): Unit = {
    usersWithAction.clear()
    for (user <- roomList) {
      getPlayer(user).get.betConfirmed = false
      usersWithAction += user
    }
    if (usersWithAction.nonEmpty) {
      currentUser = Option(usersWithAction.remove(0))
    }
    dealer.newHand()
    allPlayersConfirmedBet.value = false
  }

  def getDealerHand: ListBuffer[CardMeta] = {
    // Dealer draw card if hand value below 15
    while (getHandValue(dealer.hand) < 15) {
      dealer.addToHand(dealer.getCard)
    }
    // Reveal dealer's cards
    val cardMetaList = new ListBuffer[CardMeta]
    for(card <- dealer.hand) {
      cardMetaList += CardMeta(isPlayer = false, localPlayer, card, (cardMetaList.size+1))
    }
    roundEnd.value = true
    return cardMetaList
  }

  def isHouseWin: Boolean = {
    val dealerHandValue = getHandValue(dealer.hand)
    var bestPlayerHandValue = 0
    for (user <- roomList) {
      val playerHandValue = getHandValue(getPlayer(user).get.hand)
      if (playerHandValue <= 21 && playerHandValue > bestPlayerHandValue) {
        bestPlayerHandValue = playerHandValue
      }
    }

    if (dealerHandValue <= 21 && dealerHandValue > bestPlayerHandValue) {
      return true
    } else {
      return false
    }
  }

  def getPlayerResult(user: User): String = {
    // Security: Validate that user exists in this game
    val currentUserOpt = getPlayer(user)
    if (currentUserOpt.isEmpty) {
      println(s"[SECURITY] Attempt to get result for non-existent user: ${user.name}")
      return "Player not found in game!"
    }
    
    val currentUser = currentUserOpt.get
    val currentUserHandValue = getHandValue(currentUser.hand)
    val dealerHandValue = getHandValue(dealer.hand)
    println(s"[GAME] ${user.name}: ${currentUserHandValue} vs dealer: ${dealerHandValue}")

    if (currentUserHandValue <= 21 && currentUserHandValue > dealerHandValue) {
      adjustPlayerBalance(currentUser, isPlayerWin = true)
      return "You won!"
    } else if (currentUserHandValue > 21 && dealerHandValue > 21) {
      return "Both are bust!"
    } else if (currentUserHandValue == dealerHandValue) {
      return "A tie!"
    } else if (currentUserHandValue > 21 && dealerHandValue <=21) {
      adjustPlayerBalance(currentUser, isPlayerWin = false)
      return "You lost!"
    } else if (dealerHandValue > 21 && currentUserHandValue <= 21) {
      adjustPlayerBalance(currentUser, isPlayerWin = true)
      return "You won!"
    } else if (currentUserHandValue < dealerHandValue) {
      adjustPlayerBalance(currentUser, isPlayerWin = false)
      return "You lost!"
    } else {
      return "An unexpected error occurred."
    }
  }

  def adjustPlayerBalance(player: Player, isPlayerWin: Boolean): Unit = {
    val oldBalance = player.balance
    val betAmount = player.betAmt
    
    if (isPlayerWin) {
      player.balance += player.betAmt
      println(s"[GAME] Player ${player.user.name} won: balance ${oldBalance} -> ${player.balance} (+${betAmount})")
    } else {
      player.balance -= player.betAmt
      player.adjustBetAmt(0)
      println(s"[GAME] Player ${player.user.name} lost: balance ${oldBalance} -> ${player.balance} (-${betAmount})")
    }
  }

}
