package blackjack

import akka.actor.Address
import akka.actor.typed.receptionist.{Receptionist, ServiceKey}
import akka.actor.typed.scaladsl.Behaviors
import akka.actor.typed.scaladsl.adapter._
import akka.actor.typed.{ActorRef, ActorSystem, Behavior}
import akka.cluster.ClusterEvent.{ReachabilityEvent, ReachableMember, UnreachableMember}
import akka.cluster.typed._
import akka.management.cluster.bootstrap.ClusterBootstrap
import akka.management.scaladsl.AkkaManagement
import blackjack.model.User
import blackjack.protocol.JsonSerializable
import blackjack.validation.ValidationUtils
import com.typesafe.config.ConfigFactory
import scalafx.collections.ObservableHashSet

object Server {
  sealed trait Command extends JsonSerializable
  case class JoinChat(name: String, from: ActorRef[Client.Command]) extends Command
  case class Leave(name: String, from: ActorRef[Client.Command]) extends Command
  private final case class ReachabilityChange(reachabilityEvent: ReachabilityEvent) extends Command

  val ServerKey: ServiceKey[Server.Command] = ServiceKey("ChatServer")

  val members = new ObservableHashSet[User]()
  val unreachables = new ObservableHashSet[Address]()

  members.onChange{(ns, _) =>
    for(member <- ns){
      member.ref ! Client.MemberList(ns.toList.filter(y => ! unreachables.contains(y.ref.path.address)))
    }
  }

  unreachables.onChange{(ns, _) =>
    for(member <- members){
      member.ref ! Client.MemberList(members.toList.filter(y => ! unreachables.contains(y.ref.path.address)))
    }
  }

  def apply(): Behavior[Server.Command] = Behaviors.setup { context =>
    context.system.receptionist ! Receptionist.Register(ServerKey, context.self)

    val reachabilityAdapter = context.messageAdapter(ReachabilityChange)
    Cluster(context.system).subscriptions ! Subscribe(reachabilityAdapter, classOf[ReachabilityEvent])

    Upnp.bindPort(context)

    Behaviors.receiveMessage { message =>
      message match {
        // Keep track of unreachable members
        case ReachabilityChange(reachabilityEvent) =>
          reachabilityEvent match {
            case UnreachableMember(member) =>
              unreachables += member.address
              Behaviors.same
            case ReachableMember(member) =>
              unreachables -= member.address
              Behaviors.same
          }

        // Client join server
        case JoinChat(name, from) =>
          // Validate username and ActorRef
          val nameValidation = ValidationUtils.validateUsername(name)
          val refValidation = ValidationUtils.validateActorRef(from, "clientRef")
          
          (nameValidation, refValidation) match {
            case (Right(validatedName), Right(validatedRef)) =>
              // Check for duplicate usernames (case-insensitive)
              val existingNames = members.map(_.name.toLowerCase).toSet
              if (existingNames.contains(validatedName.toLowerCase)) {
                ValidationUtils.logSecurityEvent("DUPLICATE_JOIN_ATTEMPT", s"User $validatedName already exists")
                // Don't send error response - avoid username enumeration attacks
                Behaviors.same
              } else {
                members += model.User(validatedName, validatedRef)
                validatedRef ! Client.Joined(members.toList.filter(y => ! unreachables.contains(y.ref.path.address)))
                Behaviors.same
              }
              
            case (Left(nameError), _) =>
              ValidationUtils.logValidationFailure(nameError, s"JoinChat name from ${from.path}")
              // Log specific security concerns
              nameError match {
                case ValidationUtils.ValidationError.InvalidFormat(_, _) =>
                  ValidationUtils.logSecurityEvent("MALICIOUS_USERNAME", s"Username with invalid characters attempted")
                case ValidationUtils.ValidationError.TooLong(_, max, actual) =>
                  ValidationUtils.logSecurityEvent("OVERSIZED_USERNAME", s"Username length $actual exceeded max $max")
                case _ => // Other errors already logged
              }
              Behaviors.same
              
            case (_, Left(refError)) =>
              ValidationUtils.logValidationFailure(refError, s"JoinChat ActorRef")
              Behaviors.same
          }

        // Client left server
        case Leave(name, from) =>
          // Validate username and ActorRef before processing
          val nameValidation = ValidationUtils.validateUsername(name)
          val refValidation = ValidationUtils.validateActorRef(from, "clientRef")
          
          (nameValidation, refValidation) match {
            case (Right(validatedName), Right(validatedRef)) =>
              members -= model.User(validatedName, validatedRef)
              Behaviors.same
              
            case (Left(nameError), _) =>
              ValidationUtils.logValidationFailure(nameError, s"Leave name from ${from.path}")
              Behaviors.same
              
            case (_, Left(refError)) =>
              ValidationUtils.logValidationFailure(refError, s"Leave ActorRef")
              Behaviors.same
          }
        }
      }
  }
}

object ServerApp extends App {
  val config = ConfigFactory.load()
  val mainSystem = akka.actor.ActorSystem("HelloSystem", MyConfiguration.askServerConfig(2222).withFallback(config)) //classic
  val typedSystem: ActorSystem[Nothing] = mainSystem.toTyped
  val cluster = Cluster(typedSystem)
  cluster.manager ! Join(cluster.selfMember.address)
  AkkaManagement(mainSystem).start()
  //val serviceDiscovery = Discovery(mainSystem).discovery
  ClusterBootstrap(mainSystem).start() 
  //val greeterMain: ActorSystem[ChatServer.Command] = ActorSystem(ChatServer(), "HelloSystem")
  mainSystem.spawn(Server(), "ChatServer")
}
