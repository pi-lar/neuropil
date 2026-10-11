
# neuropil bootstrap framework

The Neuropil bootstrap framework is a collection of source code files that help to setup and
manage so called 'bootstrap' nodes (BN). 'Bootstrap' nodes are the first contact into your mesh network
and can be used to enforce authentication of nodes at a central instance. Furthermore, one or more
bootstrap nodes can be used to establish a fault tolerant entry into the network

## Setup and Communication pattern
To establish this communication pattern, the clients need to be equipped with number of BN identities 
and connection addresses. The BN need to be equipped with the appropriate authentication callback, which allows 
to verify all clients in the network. This includes e.g. the usage of a valid keystore containing
all digital identities allowed to connect, or another authentication callback which is able to verify
incoming connection requests.

Since authorization is always after authentication the pattern then uses the following setup:
The BN adds a signed random value (SRV) to its attributes on the bootstrap subject. 
Only authenticated nodes will be able to receive this SRV via their authorization callbacks,
and can then apply the SRV to their identity as well. This allows other non-bootstrap nodes to verify 
whether additional connection requests (due to the DHT piggy messages) do originate from their BN nodes.
BN may exchange their SRV values at random future events to enforce re-authentication between the client nodes.

### Authentication Steps
1) cl -> bn (authn based pre-defined identity / address)
2) bn -> cl (authn based on e.g. keystore)

### Authorization Steps (includes exchange of SRV data)
1) cl -> bn (authz) (public key known by pre-deployed identity / address)
2) bn -> cl (authz) (public key known by previous authentication step)

### P2P steps
1) cl (authn based on SRV) -> cl (authn based on SRV)

## Extension to multiple BN
In case multiple BN nodes are being used, the attribute key MUST be XORed with the BN fingerprint to identify the correct 
BN for verification of the SRV. In this way P2P clients are able to distinguish several BN nodes, and multiple SRV records 
can be transported within the attribute set of the digital identities.
A node in the Neuropil mesh can be the client of BN and, at the same time, use a BN itself. This is useful for B2B settings,
where each company runs a public BN and then also allows connection from other companies.

## Definitions and Formats

H := BLAKE2B(x)
SRV(BN) :=  (random value) | H(SIGNATURE(random value))
NP_BOOTSTRAP_ATTRIBUTE_ADDRESS := "urn:np:bootstrap:v1:address"
NP_BOOTSTRAP_ATTRIBUTE_SRV (value) := SRV(BN) 
NP_BOOTSTRAP_ATTRIBUTE_SRV (key) := H("urn:np:bootstrap:v1:srv") XOR FP(BN)
NP_BOOTSTRAP_SUBJECT := H("urn:np:bootstrap:v1:heartbeat") XOR FP(BN)

## Possible Attacks

### Stealing SRV records
An attacker may try to join the network at a random location to retrieve the 
SRV from the attribute set of any node. The attacker can the copy the SRV and 
use it to authenticate itself. 
possible mitigations:
- only send own join message if authentication was successful (prevent sending of SRV until own authentication was successful)

Please note: Although an attacker may join a network, there is still no authorization for any other data subjects, i.e. no business data is lost
