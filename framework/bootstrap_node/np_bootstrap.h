//
// SPDX-FileCopyrightText: 2016-2027 by pi-lar GmbH
// SPDX-License-Identifier: OSL-3.0
//
#ifndef _NP_BOOTSTRAP_FILE_H_
#define _NP_BOOTSTRAP_FILE_H_

#include <stdbool.h>
#include <stdint.h>

#include "neuropil.h"

enum np_bootstrap_opmode {
  BOOTSTRAP_NONE   = 0x00,
  BOOTSTRAP_SERVER = 0x01,
  BOOTSTRAP_CLIENT = 0x10,
  BOOTSTRAP_BOTH   = 0x11,
};

/**
 * @brief Initialize a bootstrap node in client or server mode. The bootstrap
 * server node is used in a network to provide a connection for all bootstrap
 * client nodes. As data channels are build dynamically on top of the overlay
 * network, the bootstrap node is the only node in the overlay network where all
 * other nodes need direct connectivity. Still, client nodes can work behind
 * firewalls in passive mode to connect to the bootstrap server.
 *
 * After the bootstrap server starts up, it adds a dedicated data channel for
 * all clients to connect. Through this data channel the bootstrap server
 * distributes a signed random value to its connected clients. This allows the
 * clients to use this signed random value within its own digital identity to
 * authenticate other nodes in the network and to build up the mesh network
 * between known (aka other bootstrap clients) nodes. The server will update the
 * digital identity with the additional attribute.
 *
 * After the bootstrap client starts up, it directly joins the bootstrap server
 * to authenticate its own identity in the network. After authentication is
 * successful, the client connects to the data channel. Only after authorization
 * of the data channel is complete, the SRV record can be retrieved from the
 * bootstrap server and added to the client identity. Direct connectivity to the
 * bootstrap node is not required anymore as long as the data channel can be
 * maintained through the overlay network. If the data channel does not receive
 * updates anymore, the client re-joins the bootstrap server to re-establish
 * participation in the overlay network.
 *
 * Note that a client can use one or more bootstrap nodes for its connectivity
 * requirements!
 *
 * @param context the context of the neuropil node
 * @param op_mode one of np_bootstrap_opmode
 * @param keystore_id The keystore id to store identities in
 * @param identity the bootstrap digital identity
 * @return enum np_return np_ok if the setup was successful, otherwise see enum
 * np_return for possible return codes
 */
NP_API_INTERN enum np_return
np_bootstrap_init(np_context                    *context,
                  const enum np_bootstrap_opmode op_mode,
                  const np_id                    keystore_id,
                  struct np_token               *identity);

/**
 * @brief adds a digital identity to the bootstrap node. If the node is a
 * server, it will simply store the digital identity and use it to authenticate
 * and authorize clients. The the node is a client, it will store the identity
 * and send a join message (assuming that a bootstrap server node has been
 * added).
 *
 * @param context
 * @param op_mode
 * @param identity
 */
NP_API_INTERN
void np_bootstrap_add(np_context              *context,
                      enum np_bootstrap_opmode op_mode,
                      struct np_token          identity);

/**
 * @brief removes a digital identity from a bootstrap node. potential data
 * channels will be stopped. authentication will be denied after additional
 * authentication requests have arrived. Existing connectivity will not be
 * touched (for now).
 *
 * @param context
 * @param op_mode
 * @param identity_fp
 */
NP_API_INTERN
void np_bootstrap_remove(np_context              *context,
                         enum np_bootstrap_opmode op_mode,
                         const np_id              identity_fp);

#endif // _NP_BOOTSTRAP_FILE_H_
