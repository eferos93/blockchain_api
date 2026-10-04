from console import Console 
from string_utils import StringUtils

type InitializeRequest {
    secret: string
    enrollmentId: string
}

type TransactionRequest {
    chaincodeid: string
    channelid: string 
    function: string
    args[0, *]: string
    sessionCookie?: string // "fabric-session=<value>", sent as the Cookie header, never in the body
}

type ExecuteTransaction {
    enrollmentId: string
    secret: string
    type: string( enum(["query", "invoke"]) )
    institution: string//( enum(["Athena Research Center", "Barcelona Supercomputing Center", "University of Barcelona"]) )
    transaction: TransactionRequest
}

type TransactionError {
    error: string
    errorDescription: string
}

// Every reply also carries the HTTP status and headers under "@header" (see responseHeaders)
interface BlockchainAPIClientInterface {
    RequestResponse:
        initialize(InitializeRequest)(undefined),
        query(TransactionRequest)(undefined),
        invoke(TransactionRequest)(undefined),
        close(undefined)(undefined)
}

interface BlockchainServiceInterface {
    RequestResponse:
        executeTransaction(ExecuteTransaction)(undefined) throws TransactionRejected( TransactionError ) TransactionFailed( TransactionError )
}


constants {
    ARCLocation = "socket://localhost:7070", //TODO this will not work, because its an orderer, need to point to peer
    BSCLocation = "socket://blockchain-api:3000",
    UBLocation = "socket://localhost:9051"
}

service BlockchainAPI {
    embed Console as Console
    embed StringUtils as StringUtils

    execution: concurrent

    outputPort BlockchainAPIPort {
        protocol: http {
            format = "json"
            debug = true
            // contentType = "application/json"
            // Copy the session cookie set by /client/ into the reply's fabricSession field
            cookies.("fabric-session") = "fabricSession"
            // Put the HTTP status in reply.("@header").statusCode. statusCodes would turn errors
            // into faults too, but drops the API's plain-text error message.
            responseHeaders = "@header"
            osc.initialize << {
                method = "post"
                alias = "client/"
            }
            osc.query << {
                method = "get"
                alias = "client/query"
                outHeaders.("Cookie") = "sessionCookie"
            }
            osc.invoke << {
                method = "post"
                alias = "client/invoke"
                outHeaders.("Cookie") = "sessionCookie"
            }
            osc.close << {
                method = "get"
                alias = "client/close"
                outHeaders.("Cookie") = "sessionCookie"
            }
        }
        interfaces: BlockchainAPIClientInterface
    }

    inputPort BlockchainService  {
        location: "local"
        interfaces: BlockchainServiceInterface
    }

    define checkExistence 
    {
        match@StringUtils(transactionReq.institution {.regex = regex})(matchRes)
    }

    // Best effort: a failed close must not hide the transaction's own result or error
    define closeGateway
    {
        scope (closeSession) {
            install( default => println@Console("Could not close the Fabric gateway session")() )
            close@BlockchainAPIPort({ sessionCookie = sessionCookie })()
        }
    }

    // The API reports errors with a 4xx/5xx status and a plain-text message. Turn them into
    // TransactionRejected (4xx) or TransactionFailed (5xx), closing the gateway first.
    define checkReply
    {
        statusCode = reply.("@header").statusCode
        undef( reply.("@header") )
        if (statusCode >= 400) {
            if (is_defined(sessionCookie)) {
                closeGateway
            }
            errorText = reply
            trim@StringUtils(errorText)(errorText)
            if (statusCode < 500) {
                throw( TransactionRejected, { error = "TransactionRejected", errorDescription = errorText } )
            } else {
                throw( TransactionFailed, { error = "TransactionFailed", errorDescription = errorText } )
            }
        }
    }

    main {
        executeTransaction(transactionReq)(response) {
            regex = "(?i).*(athena).*"
            checkExistence 
            if (matchRes == 1) {
                BlockchainAPIPort.location = ARCLocation
            }
            regex = "(?i).*(bsc|supercomputing).*"
            checkExistence 
            if (matchRes == 1) {
                BlockchainAPIPort.location = BSCLocation
            }
            regex = "(?i).*(university|ub).*"
            checkExistence 
            if (matchRes == 1) {
                BlockchainAPIPort.location = UBLocation
            }

            initialize@BlockchainAPIPort({ enrollmentId = transactionReq.enrollmentId, secret = transactionReq.secret })(reply)
            checkReply
            println@Console("Initialized blockchain client for user: " + transactionReq.enrollmentId)()
            // The API finds this user's gateway through the session cookie, so send it on every call
            sessionCookie = "fabric-session=" + reply.fabricSession
            apiRequest << transactionReq.transaction
            apiRequest.sessionCookie = sessionCookie
            undef( reply )
            if (transactionReq.type == "query") {
                query@BlockchainAPIPort(apiRequest)(reply)
            } else if (transactionReq.type == "invoke") {
                invoke@BlockchainAPIPort(apiRequest)(reply)
            }
            checkReply
            // Close the gateway, otherwise the API keeps one open connection per transaction
            closeGateway
            response << reply
            valueToPrettyString@StringUtils(response)(responseStr)
            println@Console("Transaction response: " + responseStr)()
        }
    }
}