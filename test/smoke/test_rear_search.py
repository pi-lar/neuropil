# SPDX-FileCopyrightText: 2016-2027 by pi-lar GmbH
# SPDX-License-Identifier: OSL-3.0

import unittest
import time
import math
import logging
import random

from neuropil import neuropil
from neuropil import NeuropilCluster, np_token, np_message

# from neuropil import SEARCH_SERVER, SEARCH_CLIENT, FIXED_SHINGLE_256
from neuropil_search import NeuropilSearchNode, NeuropilSearchCluster
from neuropil_search import np_searchquery, np_searchresult, np_searchentry
from misc import TestHelper
from multiprocessing import Value
from ctypes import c_char, c_bool

import random
import string
import sys

from rear_models.additional_information import AdditionalInformation

from rear_models.node_identity import NodeIdentity

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s __ %(levelname)s __ %(message)s"
)
logger = logging.getLogger(__name__)


class REARSearchTest(unittest.TestCase):
    search_node = None
    domains = []
    liqoId = []
    flavorId = []
    providerId = []
    domains = [
        "pi-lar.net",
        "fluidos.eu",
        "fbk.eu",
        "um.es",
        "polito.it",
        "example.com",
    ]

    def setUp(self):
        if REARSearchTest.search_node is None:
            print(f"setting up single search node (client/server)", end="\r")
            REARSearchTest.search_node = NeuropilSearchNode(
                4030,
                host=b"localhost",
                proto=b"udp4",
                auto_run=False,
                log_file="logs/smoke_test_rear_search.log",
                node_type=neuropil.SEARCH_NODE_SERVER,
            )
            TestHelper.disableAAA(REARSearchTest.search_node).run(0)
            logger.info(f"created search node")

        for n in range(6):
            REARSearchTest.liqoId.append(
                "".join(random.choice(string.ascii_lowercase) for i in range(12))
            )
            REARSearchTest.flavorId.append(
                "".join(random.choice(string.ascii_lowercase) for i in range(12))
            )
            REARSearchTest.providerId.append(
                "".join(random.choice(string.ascii_lowercase) for i in range(12))
            )

        # wait a while to settle initial discovery phase fo peers and search nodes
        REARSearchTest.search_node.run(0.0)
        logger.info("setUp done")

    def tearDown(self) -> None:
        REARSearchTest.search_node.shutdown()
        return super().tearDown()

    def _test_search_X_content(
        self,
        search_content=None,
        query_text=None,
        query_probability=0.75,
        **search_attributes,
    ):
        if search_content is not None and len(search_content) > 0:
            # insert the search text
            REARSearchTest.search_node.add_searchentry(
                key="".join(random.choice(string.ascii_lowercase) for i in range(12)),
                search_text=search_content,
                **search_attributes,
            )

        if query_text is not None and len(query_text) > 0:
            logger.info(f"searching for {query_text} ::")
            search_key = "".join(
                random.choice(string.ascii_lowercase) for i in range(12)
            )
            # search for previously loaded text
            REARSearchTest.search_node.query(
                key=search_key,
                search_probability=query_probability,
                search_text=query_text,
            )
            time.sleep(2)
            search_result = REARSearchTest.search_node.get_queryresult(key=search_key)
            if len(search_result) > 0:
                for result in search_result:
                    logger.info(
                        f"{result.level} :: {result.hit_counter} :: {result.label} :: {result.result_entry}"
                    )
                    search_entry: np_searchentry = result.result_entry
                    search_token: np_token = search_entry.intent
                    logger.info(
                        f"found {search_token.get_attr_bin('urn').decode()} :: {search_token.get_attr_bin('title').decode()}"
                    )
            else:
                logger.info(f"found no search entries")

    def test_search_simple_content(self):
        # let's insert some text
        liqo_id = "".join(random.choice(string.ascii_lowercase) for i in range(12))
        addon_data = AdditionalInformation(
            np_bootstrap_address=REARSearchTest.search_node.get_address(),
            LiqoID=liqo_id,
        )  # need to fetch the liqo id from the cluster
        # the NodeID should actually be the fingerprint of the fluidos identity (see line 93)
        fluidos_node_identity: NodeIdentity = NodeIdentity(
            NodeID=str(REARSearchTest.search_node.get_fingerprint()),
            Domain=REARSearchTest.domains[random.randint(0, 5)],
            IP="127.0.0.1",
            additionalInformation=addon_data,
        )
        search_attributes = {}
        search_attributes["urn"] = fluidos_node_identity.Domain
        search_attributes["title"] = fluidos_node_identity.NodeID
        logger.info(f"{fluidos_node_identity.model_dump_json()}")

        logger.info(f"insert the full search entry")
        self._test_search_X_content(
            search_content=fluidos_node_identity.model_dump_json(),
            **search_attributes,
        )

        logger.info(f"search the full search entry")
        # query for the full model
        self._test_search_X_content(
            query_text=fluidos_node_identity.model_dump_json(), query_probability=0.75
        )

        logger.info("")
        logger.info(f"search the partial search entry: no node id // 0.75 probability")
        fluidos_node_identity.NodeID = None
        self._test_search_X_content(
            query_text=fluidos_node_identity.model_dump_json(exclude_none=True),
            query_probability=0.75,
        )
        logger.info("")
        logger.info(f"search the partial search entry: no node id // 0.40 probability")
        self._test_search_X_content(
            query_text=fluidos_node_identity.model_dump_json(exclude_none=True),
            query_probability=0.40,
        )

        fluidos_node_identity.NodeID = str(REARSearchTest.search_node.get_fingerprint())
        fluidos_node_identity.Domain = None
        logger.info("")
        logger.info(f"search the partial search entry: no domain // 0.75 probability")
        self._test_search_X_content(
            query_text=fluidos_node_identity.model_dump_json(exclude_none=True),
            query_probability=0.75,
        )
        logger.info("")
        logger.info(f"search the partial search entry: no domain // 0.40 probability")
        self._test_search_X_content(
            query_text=fluidos_node_identity.model_dump_json(exclude_none=True),
            query_probability=0.40,
        )

        # hosts /etc/coredns/NodeHosts {
        #           ttl 60
        #           reload 15s
        #           fallthrough
        #         }

        logger.info(f"")
        logger.info(f"FluidOS node search test finished")
        logger.info(f"")


if __name__ == "__main__":
    fst = REARSearchTest()
    fst.setUp()
    fst.test_search_simple_content()
    fst.tearDown()
