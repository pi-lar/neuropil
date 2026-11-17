..
  SPDX-FileCopyrightText: 2016-2027 by pi-lar GmbH
..
  SPDX-License-Identifier: OSL-3.0

.. _tutorial:

===============================================================================
Tutorial
===============================================================================

A brief introduction and tutorial how to get you started with the neuropil cybersecurity mesh.


Sending messages
===============================================================================

This example explains how to setup a simple neuropil node that will send
periodic messages to a destination.

.. NOTE::
   The source code of this example is available in examples/neuropil_sender.c

.. NOTE::
   You can modify this example program and (re)build it with:
   ``scons bin/neuropil_sender``.

.. NOTE::
   You can run this example like this:
   ``LD_LIBRARY_PATH=build/lib:$LD_LIBRARY_PATH bin/neuropil_sender``
   It will create and print events to a log file in the current directory.

.. include-comment:: ../../examples/neuropil_sender.c


Receiving messages
===============================================================================

This example explains how to setup a simple neuropil node that will receive
messages on a subject.

.. NOTE::
   The source code of this example is available in examples/neuropil_receiver.c

.. NOTE::
   You can modify this example program and (re)build it with:
   ``scons bin/neuropil_receiver``.

.. NOTE::
   You can run this example like this:
   ``LD_LIBRARY_PATH=build/lib:$LD_LIBRARY_PATH bin/neuropil_receiver``.
   It will create and print events to a log file in the current directory.

.. include-comment:: ../../examples/neuropil_receiver.c


Using identities
===============================================================================

This example shows you how you can create your own digital identities and how to 
store/load digital identities to/from a keystore.

.. NOTE::
   The source code of this example is available in examples/neuropil_identity.c
   and examples/neuropil_keystore.c

.. NOTE::
   You can modify this example program and (re)build it with
   ``scons bin/neuropil_identity`` and ``scons bin/neuropil_keystore``.

.. NOTE::
   You can run this example like this:
   ``LD_LIBRARY_PATH=build/lib:$LD_LIBRARY_PATH bin/neuropil_identity`` and 
   ``LD_LIBRARY_PATH=build/lib:$LD_LIBRARY_PATH bin/neuropil_keystore``.
   It will create and print events to a log file in the current directory as
   well as giving you a smaller command line interface to create and manage identities.

.. include-comment:: ../../examples/neuropil_identity.c

.. include-comment:: ../../examples/neuropil_keystore.c

Using identities (load balancing)
===============================================================================

This example shows you how you can use digital identities to achieve load balancing between two nodes.

.. NOTE::
   The source code of this example is available in examples/neuropil_receiver_lb.c

.. NOTE::
   You can modify this example program and (re)build it with
   ``scons bin/neuropil_receiver_lb``

.. NOTE::
   You can run this example like this:
   ``LD_LIBRARY_PATH=build/lib:$LD_LIBRARY_PATH bin/neuropil_receiver_lb``.
   It will create and print events to a log file in the current directory.

.. include-comment:: ../../examples/neuropil_receiver_lb.c


Bootstrapping a network
===============================================================================

This example explains how to bootstrap a neuropil network.

.. NOTE::
   The source code of this example is available in examples/neuropil_controller.c

.. NOTE::
   You can modify this example program and (re)build it with:
   ``scons bin/neuropil_controller``.

.. NOTE::
   You can run this example like this:
   ``LD_LIBRARY_PATH=build/lib:$LD_LIBRARY_PATH bin/neuropil_controller``.
   It will create and print events to a log file in the current directory.

.. include-comment:: ../../examples/neuropil_controller.c
