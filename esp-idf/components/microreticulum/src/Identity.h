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

#include "Log.h"
#include "Bytes.h"
#include "Type.h"
#include "Cryptography/Hashes.h"
#include "Cryptography/Ed25519.h"
#include "Cryptography/X25519.h"
#include "Cryptography/Token.h"
#include "Cryptography/Stamps.h"
#include "Utilities/Memory.h"

#include <map>
#include <string>
#include <memory>
#include <mutex>
#include <vector>
#include <cassert>

namespace RNS {

	class Destination;
	class Packet;

	class Identity {

	/* There is no identity cache here any more. Every byte one held —
	 * public key, app_data, the announce packet hash — was already present in
	 * the announce the path table stored for the same destination, in a
	 * container costing ten heap blocks per hundred bytes of payload, and the
	 * two tables evicted independently so neither invariant held: a route in
	 * daily use lost its key, and keys survived for destinations with no
	 * route. recall() reads the directory pool (Directory.h) instead, which is
	 * lock-free for cross-task readers and shares one eviction order with
	 * routing. */
	public:
		Identity(bool create_keys = true);
		Identity(Type::NoneConstructor none) {
			MEMF("Identity NONE object created, this: %p, data: %p", (void*)this, (void*)_object.get());
		}
		Identity(const Identity& identity) : _object(identity._object) {
			MEMF("Identity object copy created, this: %p, data: %p", (void*)this, (void*)_object.get());
		}
		virtual ~Identity() {
			MEMF("Identity object destroyed, this: %p, data: %p", (void*)this, (void*)_object.get());
		}

		inline Identity& operator = (const Identity& identity) {
			_object = identity._object;
			MEMF("Identity object copy created by assignment, this: %p, data: %p", (void*)this, (void*)_object.get());
			return *this;
		}
		inline operator bool() const {
			return _object.get() != nullptr;
		}
		inline bool operator < (const Identity& identity) const {
			return _object.get() < identity._object.get();
		}

	public:
		void createKeys();

		/*
		:returns: The private key as *bytes*
		*/
		inline const Bytes get_private_key() const {
			assert(_object);
			return _object->_prv_bytes + _object->_sig_prv_bytes;
		}
		/*
		:returns: The public key as *bytes*
		*/
		inline const Bytes get_public_key() const {
			assert(_object);
			return _object->_pub_bytes + _object->_sig_pub_bytes;
		}
		bool load_private_key(const Bytes& prv_bytes);
		void load_public_key(const Bytes& pub_bytes);
		inline void update_hashes() {
			assert(_object);
			_object->_hash = truncated_hash(get_public_key());
			TRACEF("Identity::update_hashes: hash: %s", _object->_hash.toHex().c_str());
			_object->_hexhash = _object->_hash.toHex();
		};
		bool load(const char* path);
		bool to_file(const char* path);

		inline const Bytes& get_salt() const { assert(_object); return _object->_hash; }
		inline const Bytes get_context() const { return {Bytes::NONE}; }

		/* With a 32-byte ratchet, the ECDH target is that ephemeral key
		 * instead of the identity's long-term public key — everything else
		 * about the token is identical, so a ratcheted token is opened by the
		 * same trial in decrypt() below. Anything but 32 bytes is ignored and
		 * the identity key used. */
		const Bytes encrypt(const Bytes& plaintext, const Bytes& ratchet = {Bytes::NONE}) const;
		/* Ratchets are the destination's own ratchet PRIVATE keys, newest
		 * first. There is no selector in the token, so this is a trial
		 * decrypt: each ratchet in turn, then the identity key. */
		const Bytes decrypt(const Bytes& ciphertext_token, const std::vector<Bytes>& ratchets = {}) const;
		const Bytes sign(const Bytes& message) const;
		bool validate(const Bytes& signature, const Bytes& message) const;
		// CBA following default for reference value requires inclusiion of header
		//void prove(const Packet& packet, const Destination& destination = {Type::NONE}) const;
		void prove(const Packet& packet, const Destination& destination) const;
		void prove(const Packet& packet) const;

		static const Identity from_file(const char* path);
		static Identity recall(const Bytes& destination_hash);
		/* Blob-present only: app_data is not a directory field, so this
		 * succeeds for destinations whose raw announce we still hold. Callers
		 * that need app_data for every announce should take it from the
		 * announce itself — the fan-out carries it. */
		static Bytes recall_app_data(const Bytes& destination_hash);

		/* Announce tail layout. A ratcheted announce — context flag set —
		 * carries a 32-byte X25519 ratchet between the random hash and the
		 * signature, so everything behind the random hash moves. Every reader
		 * of an announce's tail goes through these two rather than assuming a
		 * layout; both fail closed on a packet too short to hold the field. */
		static Bytes announce_ratchet(const Packet& packet);
		static size_t announce_app_data_offset(const Packet& packet);
		/* app_data with any stamp extension stripped — what every reader of an
		 * announce's app_data must use (rns/INTERNALS.md §1.1.4). */
		static Bytes announce_app_data(const Packet& packet);
		static bool announce_ext(const Packet& packet, Cryptography::Stamps::AnnounceExt& ext);
		static Bytes strip_announce_ext(const Bytes& app_data);
		static double recall_link_cost(const Bytes& destination_hash);

		/* The ratchet a destination last advertised: empty when it advertises
		 * none, when we hold no announce for it, or when that announce is
		 * older than RATCHET_EXPIRY. Senders encrypt to this in place of the
		 * destination's identity key (Destination::encrypt), which is what
		 * gives forward secrecy outside a Link. */
		static Bytes get_ratchet(const Bytes& destination_hash);

		/* The 10-byte id upstream uses to name a ratchet in logs and on
		 * packets. Not a selector — the receiver still trial-decrypts. */
		static inline Bytes ratchet_id(const Bytes& ratchet_pub) {
			return full_hash(ratchet_pub).left(Type::Identity::NAME_HASH_LENGTH/8);
		}
		static inline Bytes ratchet_public_bytes(const Bytes& ratchet_prv) {
			return Cryptography::X25519PrivateKey::from_private_bytes(ratchet_prv)
			       ->public_key()->public_bytes();
		}
		static inline Bytes generate_ratchet() {
			return Cryptography::X25519PrivateKey::generate()->private_bytes();
		}

		/*
		Get a SHA-256 hash of passed data.

		:param data: Data to be hashed as *bytes*.
		:returns: SHA-256 hash as *bytes*
		*/
		static inline const Bytes full_hash(const Bytes& data) {
			return Cryptography::sha256(data);
		}

		/*
		Get a truncated SHA-256 hash of passed data.

		:param data: Data to be hashed as *bytes*.
		:returns: Truncated SHA-256 hash as *bytes*
		*/
		static inline const Bytes truncated_hash(const Bytes& data) {
			//p return Identity.full_hash(data)[:(Identity.TRUNCATED_HASHLENGTH//8)]
			return full_hash(data).left(Type::Identity::TRUNCATED_HASHLENGTH/8);
		}

		/*
		Get a random SHA-256 hash.

		:param data: Data to be hashed as *bytes*.
		:returns: Truncated SHA-256 hash of random data as *bytes*
		*/
		static inline const Bytes get_random_hash() {
			return truncated_hash(Cryptography::random(Type::Identity::TRUNCATED_HASHLENGTH/8));
		}

		static bool validate_announce(const Packet& packet);
		static void persist_data();
		static void exit_handler();

		// getters/setters
		inline const Bytes& encryptionPrivateKey() const { assert(_object); return _object->_prv_bytes; }
		inline const Bytes& signingPrivateKey() const { assert(_object); return _object->_sig_prv_bytes; }
		inline const Bytes& encryptionPublicKey() const { assert(_object); return _object->_pub_bytes; }
		inline const Bytes& signingPublicKey() const { assert(_object); return _object->_sig_pub_bytes; }
		inline const Bytes& hash() const { assert(_object); return _object->_hash; }
		inline std::string hexhash() const { assert(_object); return _object->_hexhash; }
		inline const Bytes& app_data() const { assert(_object); return _object->_app_data; }
		inline void app_data(const Bytes& app_data) { assert(_object); _object->_app_data = app_data; }
		inline const Cryptography::X25519PrivateKey::Ptr prv() const { assert(_object); return _object->_prv; }
		inline const Cryptography::Ed25519PrivateKey::Ptr sig_prv() const { assert(_object); return _object->_sig_prv; }
		inline const Cryptography::X25519PublicKey::Ptr pub() const { assert(_object); return _object->_pub; }
		inline const Cryptography::Ed25519PublicKey::Ptr sig_pub() const { assert(_object); return _object->_sig_pub; }

		inline std::string toString() const { if (!_object) return ""; return "{Identity:" + _object->_hash.toHex() + "}"; }

	private:
		class Object {
		public:
			Object() { MEMF("Identity::Data object created, this: %p", (void*)this); }
			virtual ~Object() { MEMF("Identity::Data object destroyed, this: %p", (void*)this); }
		private:

			Cryptography::X25519PrivateKey::Ptr _prv;
			Bytes _prv_bytes;

			Cryptography::Ed25519PrivateKey::Ptr _sig_prv;
			Bytes _sig_prv_bytes;

			Cryptography::X25519PublicKey::Ptr _pub;
			Bytes _pub_bytes;

			Cryptography::Ed25519PublicKey::Ptr _sig_pub;
			Bytes _sig_pub_bytes;

			Bytes _hash;
			std::string _hexhash;

			Bytes _app_data;

		friend class Identity;
		};
		std::shared_ptr<Object> _object;

	// CBA For access to private static members by Transport class
	friend class Transport;
	};

}
