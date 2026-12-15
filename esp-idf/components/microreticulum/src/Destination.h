/*
 * Copyright (c) 2023 Chad Attermann
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at:
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 */

#pragma once

//#include "Reticulum.h"
//#include "Link.h"
//#include "Interface.h"
#include "Identity.h"
#include "Bytes.h"
#include "Type.h"

#include <memory>
#include <string>
#include <utility>
#include <vector>
#include <map>
#include <set>
#include <cassert>
#include <functional>
#include <mutex>
#include <stdint.h>

namespace RNS {

	class Interface;
	class Link;
	class Packet;

	class RequestHandler {
	public:
		//p response_generator(path, data, request_id, link_id, remote_identity, requested_at)
		using response_generator = std::function<Bytes(const Bytes& path, const Bytes& data, const Bytes& request_id, const Bytes& link_id, const Identity& remote_identity, double requested_at)>;
	public:
		RequestHandler() = default;
		RequestHandler(const RequestHandler& handler) = default;
		RequestHandler& operator = (const RequestHandler& handler) = default;
		Bytes _path;
		response_generator _response_generator;
		Type::Destination::request_policies _allow = Type::Destination::ALLOW_NONE;
		std::set<Bytes> _allowed_list;
		bool _auto_compress = true;
	};

    /**
     * @brief A class used to describe endpoints in a Reticulum Network. Destination
	 * instances are used both to create outgoing and incoming endpoints. The
	 * destination type will decide if encryption, and what type, is used in
	 * communication with the endpoint. A destination can also announce its
	 * presence on the network, which will also distribute necessary keys for
	 * encrypted communication with it.
	 * 
	 * @param identity An instance of :ref:`RNS.Identity<api-identity>`. Can hold only public keys for an outgoing destination, or holding private keys for an ingoing.
	 * @param direction ``RNS.Destination.IN`` or ``RNS.Destination.OUT``.
	 * @param type ``RNS.Destination.SINGLE``, ``RNS.Destination.GROUP`` or ``RNS.Destination.PLAIN``.
	 * @param app_name A string specifying the app name.
	 * @param aspects Any non-zero number of string arguments.
	 */
	class Destination {

	public:
		class Callbacks {
		public:
			using link_established = void(*)(Link& link);
			//using packet = void(*)(uint8_t* data, uint16_t data_len, Packet *packet);
			using packet = void(*)(const Bytes& data, const Packet& packet);
			using proof_requested = bool(*)(const Packet& packet);
		public:
			link_established _link_established = nullptr;
			packet _packet = nullptr;
			proof_requested _proof_requested = nullptr;
		friend class Destination;
		};

		using PathResponse = std::pair<double, Bytes>;

	public:
		Destination(Type::NoneConstructor none) {
			MEMF("Destination NONE object created, this: %p", (void*)this);
		}
		Destination(const Destination& destination) : _object(destination._object) {
			MEMF("Destination object copy created, this: %p, data: %p", (void*)this, (void*)_object.get());
		}
		Destination(
			const Identity& identity,
			const Type::Destination::directions direction,
			const Type::Destination::types type,
			const char* app_name,
			const char* aspects
		);
		Destination(
			const Identity& identity,
			const Type::Destination::directions direction,
			const Type::Destination::types type,
			const Bytes& hash
		);
		virtual ~Destination();

		inline Destination& operator = (const Destination& destination) {
			_object = destination._object;
			MEMF("Destination object copy created by assignment, this: %p, data: %p", (void*)this, (void*)_object.get());
			return *this;
		}
		inline operator bool() const {
			return _object.get() != nullptr;
		}
		inline bool operator < (const Destination& destination) const {
			return _object.get() < destination._object.get();
		}

	public:
		static std::string expand_name(const Identity& identity, const char* app_name, const char* aspects);
		static Bytes hash(const Identity& identity, const char* app_name, const char* aspects);
		static Bytes name_hash(const char* app_name, const char* aspects);
		static std::vector<std::string> app_and_aspects_from_name(const char* full_name);
		static Bytes hash_from_name_and_identity(const char* full_name, const Identity& identity);

	public:
		//Packet announce(const Bytes& app_data = {}, bool path_response = false, const Interface& attached_interface = {Type::NONE}, const Bytes& tag = {}, bool send = true);
		Packet announce(const Bytes& app_data, bool path_response, const Interface& attached_interface, const Bytes& tag = {}, bool send = true);
		Packet announce(const Bytes& app_data = {}, bool path_response = false);

		/*
		Set or query whether the destination accepts incoming link requests.

		:param accepts: If ``True`` or ``False``, this method sets whether the destination accepts incoming link requests. If not provided or ``None``, the method returns whether the destination currently accepts link requests.
		:returns: ``True`` or ``False`` depending on whether the destination accepts incoming link requests, if the *accepts* parameter is not provided or ``None``.
		*/
		inline void accepts_links(bool accepts) { assert(_object); _object->_accept_link_requests = accepts; }
		inline bool accepts_links() { assert(_object); return _object->_accept_link_requests; }

		/*
			Registers a function to be called when a link has been established to
			this destination.

			:param callback: A function or method with the signature *callback(link)* to be called when a new link is established with this destination.
		*/
		inline void set_link_established_callback(Callbacks::link_established callback) {
			assert(_object);
			_object->_callbacks._link_established = callback;
		}
		/*
			Registers a function to be called when a packet has been received by
			this destination.

			:param callback: A function or method with the signature *callback(data, packet)* to be called when this destination receives a packet.
		*/
		inline void set_packet_callback(Callbacks::packet callback)  {
			assert(_object);
			_object->_callbacks._packet = callback;
		}
		/*
			Registers a function to be called when a proof has been requested for
			a packet sent to this destination. Allows control over when and if
			proofs should be returned for received packets.

			:param callback: A function or method to with the signature *callback(packet)* be called when a packet that requests a proof is received. The callback must return one of True or False. If the callback returns True, a proof will be sent. If it returns False, a proof will not be sent.
		*/
		inline void set_proof_requested_callback(Callbacks::proof_requested callback)  {
			assert(_object);
			_object->_callbacks._proof_requested = callback;
		}

		/*
		Sets the destinations proof strategy.

		:param proof_strategy: One of ``RNS.Destination.PROVE_NONE``, ``RNS.Destination.PROVE_ALL`` or ``RNS.Destination.PROVE_APP``. If ``RNS.Destination.PROVE_APP`` is set, the `proof_requested_callback` will be called to determine whether a proof should be sent or not.
		*/
		inline void set_proof_strategy(Type::Destination::proof_strategies proof_strategy) {
			assert(_object);
			//if (proof_strategy <= PROOF_NONE) {
			//	throw throw std::invalid_argument("Unsupported proof strategy");
			//}
			_object->_proof_strategy = proof_strategy;
		}

		/*
			Registers a request handler.

			:param path: The path for the request handler to be registered.
			:param response_generator: A callable returning a Bytes response (or empty for no response).
			:param allow: One of ``ALLOW_NONE``, ``ALLOW_ALL`` or ``ALLOW_LIST``.
			:param allowed_list: A list of identity hashes permitted to invoke this handler when ``allow == ALLOW_LIST``.
		*/
		void register_request_handler(
			const Bytes& path,
			RequestHandler::response_generator response_generator,
			Type::Destination::request_policies allow = Type::Destination::ALLOW_NONE,
			const std::vector<Bytes>& allowed_list = {}
		);
		/*
			Deregisters a request handler.

			:param path: The path for the request handler to be deregistered.
			:returns: True if the handler was deregistered, otherwise False.
		*/
		bool deregister_request_handler(const Bytes& path);

		// CBA Spangap patch: thread-safe lookup helper used by Link::handle_request.
		// Returns true and copies the entry into `out` under the registration mutex,
		// false if no handler is registered for `path_hash`.
		bool find_request_handler(const Bytes& path_hash, RequestHandler& out) const;

		void receive(const Packet& packet);
		void incoming_link_request(const Bytes& data, const Packet& packet);

		virtual const Bytes encrypt(const Bytes& data);
		virtual const Bytes decrypt(const Bytes& data);
		virtual const Bytes sign(const Bytes& message);

		/*
			Ratchets: forward secrecy for packets sent to this destination
			outside a Link (a Link performs its own ephemeral exchange, so it
			needs none). Enabling makes announce() advertise the newest
			ratchet's public half — an extra 32 bytes, flagged by the
			announce's context flag — rotate on Type::Destination::
			RATCHET_INTERVAL, and makes decrypt() try every retained ratchet
			before the identity key.

			`privs` are our own ratchet PRIVATE keys, newest first, and
			`latest_time` the OS::time() of the rotation that made privs[0],
			both as loaded from wherever the embedder keeps them; empty privs
			start a fresh set. mR has no storage of its own, so `persist` is
			called with the new set and its rotation time on every rotation
			and the embedder writes both back — a ratchet that does not
			survive a reboot black-holes every message already in flight to
			it, and a rotation time that does not survive one makes every
			reboot rotate, which shrinks the retained window to
			RATCHET_COUNT reboots.

			A `latest_time` ahead of the clock holds the loaded ratchet
			until the clock catches up: that is a boot on the pre-sync epoch,
			and a late rotation loses nothing where an early one loses mail.
			An embedder with no valid clock at rotation time should persist
			0 rather than its uptime.
		*/
		void enable_ratchets(const std::vector<Bytes>& privs, double latest_time,
		                     std::function<void(const std::vector<Bytes>&, double)> persist = nullptr);
		void disable_ratchets();
		/* Generates a ratchet if the interval has elapsed (or none is held),
		   persists, and reports whether the set changed. announce() calls this
		   for itself; nothing else has to drive it. */
		bool rotate_ratchets();
		inline bool ratchets_enabled() const { assert(_object); return _object->_ratchets_enabled; }
		inline const std::vector<Bytes>& ratchets() const { assert(_object); return _object->_ratchets; }
		/* The public half we are currently advertising, or empty. */
		Bytes latest_ratchet() const;

		/* The announce stamp: what it covers never changes for a destination,
		 * so one is made once and set here for good. Setting it drops cached
		 * path responses, which were built without it. */
		inline Bytes stamp_material() const { assert(_object); return _object->_hash + _object->_identity.get_public_key() + _object->_name_hash; }
		inline const Bytes& stamp() const { assert(_object); return _object->_stamp; }
		inline void stamp(const Bytes& stamp) { assert(_object); _object->_stamp = stamp; _object->_path_responses.clear(); }

		// CBA
		bool has_link(const Link& link);
		void remove_link(const Link& link);

		inline std::string toString() const { if (!_object) return ""; return "{Destination:" + _object->_hash.toHex() + "}"; }

		// getters
		inline Type::Destination::types type() const { assert(_object); return _object->_type; }
		inline Type::Destination::directions direction() const { assert(_object); return _object->_direction; }
		inline Type::Destination::proof_strategies proof_strategy() const { assert(_object); return _object->_proof_strategy; }
		inline const Bytes& hash() const { assert(_object); return _object->_hash; }
		inline uint16_t mtu() const { assert(_object); return _object->_mtu; }
		// CBA LINK
		//inline const Bytes& link_id() const { assert(_object); return _object->_link_id; }
		//inline Type::Link::status status() const { assert(_object); return _object->_status; }
		inline const Callbacks& callbacks() const { assert(_object); return _object->_callbacks; }
		inline const Identity& identity() const { assert(_object); return _object->_identity; }
		inline const std::map<Bytes, PathResponse>& path_responses() const { assert(_object); return _object->_path_responses; }
		inline const std::map<Bytes, RequestHandler>& request_handlers() const { assert(_object); return _object->_request_handlers; }

		// setters
		// CBA Don't allow changing destination hash after construction since it's used as key in collections
		//inline void hash(const Bytes& hash) { assert(_object); _object->_hash = hash; _object->_hexhash = _object->_hash.toHex(); }
		inline void type(Type::Destination::types type) { assert(_object); _object->_type = type; }
		inline void mtu(uint16_t mtu) { assert(_object); _object->_mtu = mtu; }
		// CBA LINK
		//inline void link_id(const Bytes& id) { assert(_object); _object->_link_id = id; }
		//inline void last_outbound(double time) { assert(_object); _object->_last_outbound = time; }
		//inline void increment_tx() { assert(_object); ++_object->_tx; }
		//inline void increment_txbytes(uint16_t bytes) { assert(_object); _object->_txbytes += bytes; }

	private:
		class Object {
		public:
			Object(const Identity& identity) : _identity(identity) { MEMF("Destination::Data object created, this: %p", (void*)this); }
			virtual ~Object() { MEMF("Destination::Data object destroyed, this: %p", (void*)this); }
		private:
			bool _accept_link_requests = true;
			Callbacks _callbacks;
			std::map<Bytes, RequestHandler> _request_handlers;
			// CBA Spangap patch: guards _request_handlers for safe (de)register vs
			// dispatch. Recursive so a response_generator may itself touch the table.
			mutable std::recursive_mutex _request_handlers_mux;
			Type::Destination::types _type;
			Type::Destination::directions _direction;
			Type::Destination::proof_strategies _proof_strategy = Type::Destination::PROVE_NONE;
			uint16_t _mtu = 0;

			std::map<Bytes, PathResponse> _path_responses;
			std::set<Link> _links;

			Identity _identity;
			std::string _name;

			// Generate the destination address hash
			Bytes _hash;
			Bytes _name_hash;
			std::string _hexhash;

			/* Our own ratchet private keys, newest first, and the clock that
			 * paces rotation. Only meaningful on an IN destination — an OUT
			 * destination encrypts to the *peer's* ratchet, which is read out
			 * of their announce (Identity::get_ratchet) and never held here. */
			bool _ratchets_enabled = false;
			std::vector<Bytes> _ratchets;
			double _latest_ratchet_time = 0;
			std::function<void(const std::vector<Bytes>&, double)> _ratchet_persist;

			Bytes _stamp;

			// CBA TODO when is _default_app_data a "callable"?
			Bytes _default_app_data;
			//z _callback = None
			//z _proofcallback = None

			// CBA LINK
			// CBA _link_id is expected by Packet but only present in Link
			// CBA TODO determine if Link needs to inherit from Destination or vice-versa
			//Bytes _link_id;

			//Type::Link::status _status;

			//double _last_outbound = 0.0;
			//uint16_t _tx = 0;
			//uint32_t _txbytes = 0;

		friend class Destination;
		};
		std::shared_ptr<Object> _object;

	};

}
