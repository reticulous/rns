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

#include "Destination.h"

#include "Transport.h"
#include "Interface.h"
#include "Packet.h"
#include "Log.h"

#include <vector>
#include <time.h>
#include <string.h>

using namespace RNS;
using namespace RNS::Type::Destination;
using namespace RNS::Utilities;

Destination::Destination(const Identity& identity, const directions direction, const types type, const char* app_name, const char* aspects) : _object(new Object(identity)) {
	assert(_object);
	MEMF("Destination object creating..., this: %p, data: %p", (void*)this, (void*)_object.get());

	// Check input values and build name string
	if (strchr(app_name, '.') != nullptr) {
		throw std::invalid_argument("Dots can't be used in app names");
	}
	//TRACEF("Destination::Destination: app name: %s", app_name);

	_object->_type = type;
	_object->_direction = direction;

	std::string fullaspects(aspects);
	if (!identity && direction == IN && _object->_type != PLAIN) {
		TRACE("Destination::Destination: identity not provided, creating new one");
		_object->_identity = Identity();
		// CBA TODO determine why identity.hexhash is added both here and by expand_name called below
		fullaspects += "." + _object->_identity.hexhash();
	}
	//TRACEF("Destination::Destination: full aspects: %s", fullaspects.c_str());

	if (_object->_identity && _object->_type == PLAIN) {
		throw std::invalid_argument("Selected destination type PLAIN cannot hold an identity");
	}

	_object->_name = expand_name(_object->_identity, app_name, fullaspects.c_str());
	//TRACEF("Destination::Destination: name: %s", _object->_name.c_str());

	// Generate the destination address hash
	//TRACE("Destination::Destination: creating hash...");
	_object->_hash = hash(_object->_identity, app_name, fullaspects.c_str());
	_object->_hexhash = _object->_hash.toHex();
	TRACEF("Destination::Destination: hash: %s", _object->_hash.toHex().c_str());
	//TRACE("Destination::Destination: creating name hash...");
    //p self.name_hash = RNS.Identity.full_hash(self.expand_name(None, app_name, *aspects).encode("utf-8"))[:(RNS.Identity.NAME_HASH_LENGTH//8)]
	_object->_name_hash = name_hash(app_name, aspects);
	//TRACEF("Destination::Destination: name hash: %s", _object->_name_hash.toHex().c_str());

	//TRACE("Destination::Destination: calling register_destination");
	Transport::register_destination(*this);

	MEMF("Destination object created, this: %p, data: %p", (void*)this, (void*)_object.get());
}

Destination::Destination(const Identity& identity, const Type::Destination::directions direction, const Type::Destination::types type, const Bytes& hash) : _object(new Object(identity)) {
	assert(_object);
	MEMF("Destination object creating..., this: %p, data: %p", (void*)this, (void*)_object.get());

	_object->_type = type;
	_object->_direction = direction;

	if (_object->_identity && _object->_type == PLAIN) {
		throw std::invalid_argument("Selected destination type PLAIN cannot hold an identity");
	}

	_object->_hash = hash;
	_object->_hexhash = _object->_hash.toHex();
	TRACEF("Destination::Destination: hash: %s", _object->_hash.toHex().c_str());
	//TRACE("Destination::Destination: creating name hash...");
    //p self.name_hash = RNS.Identity.full_hash(self.expand_name(None, app_name, *aspects).encode("utf-8"))[:(RNS.Identity.NAME_HASH_LENGTH//8)]
	_object->_name_hash = name_hash("unknown", "unknown");
	//TRACEF("Destination::Destination: name hash: %s", _object->_name_hash.toHex().c_str());

	//TRACE("Destination::Destination: calling register_destination");
	Transport::register_destination(*this);

	MEMF("Destination object created, this: %p, data: %p", (void*)this, (void*)_object.get());
}

/*virtual*/ Destination::~Destination() {
	MEMF("Destination object destroyed, this: %p, data: %p", (void*)this, (void*)_object.get());
	if (_object && _object.use_count() == 1) {
		MEM("Destination object has last data reference");

		// CBA Can't call deregister_destination here because it's possible (likely even) that Destination
		//  is being destructed from that same collection which will result in a llop and memory errors.
		//TRACE("Destination::~Destination: calling deregister_destination");
		//Transport::deregister_destination(*this);
	}
}

/*
:returns: A destination name in adressable hash form, for an app_name and a number of aspects.
*/
/*static*/ Bytes Destination::hash(const Identity& identity, const char* app_name, const char* aspects) {
	//p name_hash = Identity::full_hash(Destination.expand_name(None, app_name, *aspects).encode("utf-8"))[:(RNS.Identity.NAME_HASH_LENGTH//8)]
	//p addr_hash_material = name_hash
	Bytes addr_hash_material = name_hash(app_name, aspects);
	if (identity) {
		addr_hash_material << identity.hash();
	}

    //p return RNS.Identity.full_hash(addr_hash_material)[:RNS.Reticulum.TRUNCATED_HASHLENGTH//8]
	// CBA TODO valid alternative?
	//return Identity::full_hash(addr_hash_material).left(Type::Reticulum::TRUNCATED_HASHLENGTH/8);
	return Identity::truncated_hash(addr_hash_material);
}

/*
:returns: A name in hash form, for an app_name and a number of aspects.
*/
/*static*/ Bytes Destination::name_hash(const char* app_name, const char* aspects) {
	//p name_hash = Identity::full_hash(Destination.expand_name(None, app_name, *aspects).encode("utf-8"))[:(RNS.Identity.NAME_HASH_LENGTH//8)]
	return Identity::full_hash(expand_name({Type::NONE}, app_name, aspects)).left(Type::Identity::NAME_HASH_LENGTH/8);
}

/*
:returns: A tuple containing the app name and a list of aspects, for a full-name string.
*/
/*static*/ std::vector<std::string> Destination::app_and_aspects_from_name(const char* full_name) {
	//p components = full_name.split(".")
	//p return (components[0], components[1:])
	std::vector<std::string> components;
	std::string name(full_name);
	std::size_t pos = name.find('.');
	components.push_back(name.substr(0, pos));
	if (pos != std::string::npos) {
		components.push_back(name.substr(pos+1));
	}
	return components;
}

/*
:returns: A destination name in adressable hash form, for a full name string and Identity instance.
*/
/*static*/ Bytes Destination::hash_from_name_and_identity(const char* full_name, const Identity& identity) {
	//p app_name, aspects = Destination.app_and_aspects_from_name(full_name)
	//p return Destination.hash(identity, app_name, *aspects)
	std::vector<std::string> components = app_and_aspects_from_name(full_name);
	if (components.size() == 0) {
		return {Bytes::NONE};
	}
	if (components.size() == 1) {
		return hash(identity, components[0].c_str(), "");
	}
	return hash(identity, components[0].c_str(), components[1].c_str());
}

/*
:returns: A string containing the full human-readable name of the destination, for an app_name and a number of aspects.
*/
/*static*/ std::string Destination::expand_name(const Identity& identity, const char* app_name, const char* aspects) {

	if (strchr(app_name, '.') != nullptr) {
		throw std::invalid_argument("Dots can't be used in app names");
	}

	std::string name(app_name);

	// Empty aspects must add no separator: an app-name-only destination
	// (e.g. rnsh's "rnsh") expands to "rnsh", not "rnsh.". A trailing dot
	// changes the name_hash and yields a different address than upstream
	// RNS computes for the same destination, breaking interop.
	if (aspects != nullptr && aspects[0] != '\0') {
		name += std::string(".") + aspects;
	}

	if (identity) {
		name += "." + identity.hexhash();
	}

	return name;
}

/*
Creates an announce packet for this destination and broadcasts it on all
relevant interfaces. Application specific data can be added to the announce.

:param app_data: *bytes* containing the app_data.
:param path_response: Internal flag used by :ref:`RNS.Transport<api-transport>`. Ignore.
*/
//Packet Destination::announce(const Bytes& app_data /*= {}*/, bool path_response /*= false*/, const Interface& attached_interface /*= {Type::NONE}*/, const Bytes& tag /*= {}*/, bool send /*= true*/) {
Packet Destination::announce(const Bytes& app_data, bool path_response, const Interface& attached_interface, const Bytes& tag /*= {}*/, bool send /*= true*/) {
	assert(_object);
	TRACE("Destination::announce: announcing destination...");

	if (_object->_type != SINGLE) {
		throw std::invalid_argument("Only SINGLE destination types can be announced");
	}

	if (_object->_direction != IN) {
		throw std::invalid_argument("Only IN destination types can be announced");
	}

	try {
		double now = OS::time();
		auto it = _object->_path_responses.begin();
		while (it != _object->_path_responses.end()) {
			// vector
			//Response& entry = *it;
			// map
			PathResponse& entry = (*it).second;
			if (now > (entry.first + PR_TAG_WINDOW)) {
				it = _object->_path_responses.erase(it);
			}
			else {
				++it;
			}
		}

		Bytes announce_data;
		/* Set once a ratchet is actually in announce_data. Flagging an
		 * announce that carries none would mis-slice it at every receiver and
		 * fail its signature — so the flag follows the bytes, not the
		 * setting. Cached path responses were built under the setting in force
		 * at the time, which is why enable/disable clears that cache. */
		bool ratcheted = false;

/*
		// CBA TEST
		TRACE("Destination::announce: performing path test...");
		TRACE("Destination::announce: inserting path...");
		_object->_path_responses.insert({Bytes("foo_tag"), {0, Bytes("this is foo tag")}});
		TRACE("Destination::announce: inserting path...");
		_object->_path_responses.insert({Bytes("test_tag"), {0, Bytes("this is test tag")}});
		if (path_response) {
			TRACE("Destination::announce: path_response is true");
		}
		if (!tag.empty()) {
			TRACE("Destination::announce: tag is specified");
			std::string tagstr((const char*)tag.data(), tag.size());
			DEBUGF("Destination::announce: tag: %s", tagstr.c_str());
			DEBUGF("Destination::announce: tag len: %lu", tag.size());
			TRACE("Destination::announce: searching for tag...");
			if (_object->_path_responses.find(tag) != _object->_path_responses.end()) {
				TRACE("Destination::announce: found tag in _path_responses");
				DEBUGF("Destination::announce: data: %s", _object->_path_responses[tag].second.toString().c_str());
			}
			else {
				TRACE("Destination::announce: tag not found in _path_responses");
			}
		}
		TRACE("Destination::announce: path test finished");
*/

		if (path_response && !tag.empty() && _object->_path_responses.find(tag) != _object->_path_responses.end()) {
			// This code is currently not used, since Transport will block duplicate
			// path requests based on tags. When multi-path support is implemented in
			// Transport, this will allow Transport to detect redundant paths to the
			// same destination, and select the best one based on chosen criteria,
			// since it will be able to detect that a single emitted announce was
			// received via multiple paths. The difference in reception time will
			// potentially also be useful in determining characteristics of the
			// multiple available paths, and to choose the best one.
			//z TRACEF("Using cached announce data for answering path request with tag %s", RNS.prettyhexrep(tag).c_str());
			announce_data << _object->_path_responses[tag].second;
			ratcheted = _object->_ratchets_enabled;
		}
		else {
			Bytes destination_hash = _object->_hash;
			//p random_hash = Identity::get_random_hash()[0:5] << int(time.time()).to_bytes(5, "big")
			// CBA Append 5-byte big-endian timestamp to random_hash
			uint64_t now = (uint64_t)OS::time();
			uint8_t time_bytes[5] = {
				(uint8_t)((now >> 32) & 0xFF),
				(uint8_t)((now >> 24) & 0xFF),
				(uint8_t)((now >> 16) & 0xFF),
				(uint8_t)((now >>  8) & 0xFF),
				(uint8_t)( now        & 0xFF)
			};
			Bytes random_hash = Cryptography::random(5) + Bytes(time_bytes, 5);

			Bytes new_app_data(app_data);
			if (new_app_data.empty() && !_object->_default_app_data.empty()) {
				new_app_data = _object->_default_app_data;
			}

			/* Spangap fork: the stamp extension goes after app_data and inside
			 * the signature. With no stamp yet the announce is held rather than
			 * sent bare — stock nodes would only drop it — and the request
			 * starts the search; the embedder announces again when it lands. */
			if (Transport::stamps_generate()) {
				if (_object->_stamp.size() != Cryptography::Stamps::STAMP_LEN) {
					Bytes stamp = Transport::request_destination_stamp(*this);
					if (stamp.size() != Cryptography::Stamps::STAMP_LEN) {
						DEBUGF("Announce for %s held until its stamp is ready", _object->_hash.toHex().c_str());
						return {Type::NONE};
					}
					_object->_stamp = stamp;
				}
				uint8_t ext[Cryptography::Stamps::ANNOUNCE_EXT_LEN];
				Cryptography::Stamps::build_announce_ext(_object->_stamp.data(),
					Cryptography::Stamps::cost_fp(Transport::link_cost(), Cryptography::Stamps::LINK_COST_CAP), ext);
				new_app_data.append(ext, sizeof(ext));
			}

			/* Rotation is driven from here, as upstream does it: the interval
			 * gate means a burst of per-interface announces airs one ratchet,
			 * and a destination that never announces never rotates — nobody
			 * could have heard a new ratchet anyway. */
			Bytes ratchet;
			if (_object->_ratchets_enabled) {
				rotate_ratchets();
				ratchet = latest_ratchet();
				ratcheted = (bool)ratchet;
			}

			Bytes signed_data;
			//TRACEF("Destination::announce: hash:         %s", _object->_hash.toHex().c_str());
			//TRACEF("Destination::announce: public key:   %s", _object->_identity.get_public_key().toHex().c_str());
			//TRACEF("Destination::announce: name hash:    %s", _object->_name_hash.toHex().c_str());
			//TRACEF("Destination::announce: random hash:  %s", random_hash.toHex().c_str());
			//TRACEF("Destination::announce: app data:     %s", new_app_data.toHex().c_str());
			//TRACEF("Destination::announce: app data text:%s", new_app_data.toString().c_str());
			signed_data << _object->_hash << _object->_identity.get_public_key() << _object->_name_hash << random_hash;
			if (ratchet) {
				signed_data << ratchet;
			}
			if (new_app_data) {
				signed_data << new_app_data;
			}
			//TRACEF("Destination::announce: signed data:  %s", signed_data.toHex().c_str());

			Bytes signature(_object->_identity.sign(signed_data));
			//TRACEF("Destination::announce: signature:    %s", signature.toHex().c_str());

			announce_data << _object->_identity.get_public_key() << _object->_name_hash << random_hash;
			if (ratchet) {
				announce_data << ratchet;
			}
			announce_data << signature;

			if (new_app_data) {
				announce_data << new_app_data;
			}

			// CBA ACCUMULATES
			try {
				_object->_path_responses.insert({tag, {OS::time(), announce_data}});
			}
			catch (const std::bad_alloc&) {
				ERRORF("announce: bad_alloc - OUT OF MEMORY, path response not stored for %s", _object->_hash.toHex().c_str());
			}
			catch (const std::exception& e) {
				ERRORF("announce: exception storing path response: %s", e.what());
			}
		}
		//TRACEF("Destination::announce: announce_data:%s", announce_data.toHex().c_str());

		Type::Packet::context_types announce_context = Type::Packet::CONTEXT_NONE;
		if (path_response) {
			announce_context = Type::Packet::PATH_RESPONSE;
		}

		//TRACE("Destination::announce: creating announce packet...");
		//p announce_packet = RNS.Packet(self, announce_data, RNS.Packet.ANNOUNCE, context = announce_context, attached_interface = attached_interface)
		//Packet announce_packet(*this, announce_data, Type::Packet::ANNOUNCE, announce_context, Type::Transport::BROADCAST, Type::Packet::HEADER_1, nullptr, attached_interface);
		/* The context flag is what tells a receiver the announce carries a
		 * ratchet — the field itself is unmarked. */
		Packet announce_packet(*this, attached_interface, announce_data, Type::Packet::ANNOUNCE, announce_context, Type::Transport::BROADCAST, Type::Packet::HEADER_1,
		                       {Bytes::NONE}, true,
		                       ratcheted ? Type::Packet::FLAG_SET : Type::Packet::FLAG_UNSET);

		if (send) {
			TRACE("Destination::announce: sending announce packet...");
			announce_packet.send();
			/* Return the sent packet (not NONE) so callers can tell whether it
			 * actually went out: Packet::send() sets _sent only when an
			 * interface accepted it, and clears it when none could. Without
			 * this, an announce that reached no OUT interface is indistinguish-
			 * able from a delivered one and gets logged as success. */
			return announce_packet;
		}
		else {
			return announce_packet;
		}
	}
	catch (const std::bad_alloc&) {
		ERRORF("announce: bad_alloc - OUT OF MEMORY, announce not sent for %s", _object->_hash.toHex().c_str());
		return {Type::NONE};
	}
	catch (const std::exception& e) {
		ERRORF("announce: exception during announce: %s", e.what());
		return {Type::NONE};
	}
}

Packet Destination::announce(const Bytes& app_data /*= {}*/, bool path_response /*= false*/) {
	return announce(app_data, path_response, {Type::NONE});
}


/*
Registers a request handler.

:param path: The path for the request handler to be registered.
:param response_generator: A callable with the signature *response_generator(path, data, request_id, link_id, remote_identity, requested_at)* to be called. Whatever this function returns will be sent as a response to the requester. If the function returns empty Bytes, no response will be sent.
:param allow: One of ``ALLOW_NONE``, ``ALLOW_ALL`` or ``ALLOW_LIST``. If ``ALLOW_LIST`` is set, the request handler will only respond to requests for identified peers in the supplied list.
:param allowed_list: A list of :ref:`Identity<api-identity>` hashes.
:raises: ``std::invalid_argument`` if any of the supplied arguments are invalid.
*/
void Destination::register_request_handler(const Bytes& path, RequestHandler::response_generator response_generator, request_policies allow /*= ALLOW_NONE*/, const std::vector<Bytes>& allowed_list /*= {}*/) {
	assert(_object);
	if (!path) {
		throw std::invalid_argument("Invalid path specified");
	}
	if (!response_generator) {
		throw std::invalid_argument("Invalid response generator specified");
	}
	if (allow != ALLOW_NONE && allow != ALLOW_ALL && allow != ALLOW_LIST) {
		throw std::invalid_argument("Invalid request policy");
	}

	Bytes path_hash = Identity::truncated_hash(path);
	RequestHandler handler;
	handler._path = path;
	handler._response_generator = std::move(response_generator);
	handler._allow = allow;
	for (const Bytes& id_hash : allowed_list) {
		handler._allowed_list.insert(id_hash);
	}

	std::lock_guard<std::recursive_mutex> _lk(_object->_request_handlers_mux);
	_object->_request_handlers[path_hash] = std::move(handler);
	TRACEF("Destination::register_request_handler: registered path %s -> hash %s", path.toString().c_str(), path_hash.toHex().c_str());
}

/*
Deregisters a request handler.

:param path: The path for the request handler to be deregistered.
:returns: True if the handler was deregistered, otherwise False.
*/
bool Destination::deregister_request_handler(const Bytes& path) {
	assert(_object);
	Bytes path_hash = Identity::truncated_hash(path);
	std::lock_guard<std::recursive_mutex> _lk(_object->_request_handlers_mux);
	auto it = _object->_request_handlers.find(path_hash);
	if (it != _object->_request_handlers.end()) {
		_object->_request_handlers.erase(it);
		return true;
	}
	return false;
}

bool Destination::find_request_handler(const Bytes& path_hash, RequestHandler& out) const {
	assert(_object);
	std::lock_guard<std::recursive_mutex> _lk(_object->_request_handlers_mux);
	auto it = _object->_request_handlers.find(path_hash);
	if (it == _object->_request_handlers.end()) {
		return false;
	}
	out = it->second;
	return true;
}

void Destination::receive(const Packet& packet) {
	assert(_object);
	if (packet.packet_type() == Type::Packet::LINKREQUEST) {
		Bytes plaintext(packet.data());
		incoming_link_request(plaintext, packet);
	}
	else {
		// CBA TODO Why isn't the Packet decrypting itself?
		Bytes plaintext(decrypt(packet.data()));
		//TRACEF("Destination::receive: decrypted data: %s", plaintext.toHex().c_str());
		if (plaintext) {
			if (packet.packet_type() == Type::Packet::DATA) {
				if (_object->_callbacks._packet) {
					try {
						_object->_callbacks._packet(plaintext, packet);
					}
					catch (const std::exception& e) {
						DEBUGF("Error while executing receive callback from %s. The contained exception was: %s", toString().c_str(), e.what());
					}
				}
				else {
					INFOF("Destination %s: inbound DATA decrypted but no packet callback registered — dropped", toString().c_str());
				}
			}
		}
		else {
			// Spangap diagnostic: a packet Transport already matched to this
			// local destination failed to decrypt, logged at info level with
			// where it came from. A token is ephemeral key 32 + IV 16 +
			// n*16 + HMAC 32, so a token length that is not a multiple of 16
			// marks bytes lost or added in transit, not a key mismatch.
			const Bytes& token = packet.data();
			const Interface& iface = packet.receiving_interface();
			INFOF("Destination %s: inbound %s decrypt FAILED (%zuB ciphertext%s) via %s hops %u raw %zuB head %s — packet dropped",
			      toString().c_str(),
			      packet.packet_type() == Type::Packet::DATA ? "DATA" : "non-DATA",
			      token.size(),
			      (token.size() % 16) ? ", not a multiple of 16: truncated/corrupt" : "",
			      iface ? iface.name().c_str() : "?",
			      (unsigned)packet.hops(),
			      packet.raw().size(),
			      token.left(8).toHex().c_str());
		}
	}
}

void Destination::incoming_link_request(const Bytes& data, const Packet& packet) {
	assert(_object);
	if (_object->_accept_link_requests) {
TRACE("***** Accepting link request");
		RNS::Link link = Link::validate_request(*this, data, packet);
		if (link) {
			try {
				_object->_links.insert(link);
			}
			catch (const std::bad_alloc&) {
				ERROR("incoming_link_request: bad_alloc - OUT OF MEMORY, link not tracked");
			}
			catch (const std::exception& e) {
				ERRORF("incoming_link_request: exception tracking link: %s", e.what());
			}
		}
	}
}

void Destination::enable_ratchets(const std::vector<Bytes>& privs, double latest_time,
                                  std::function<void(const std::vector<Bytes>&, double)> persist /*= nullptr*/) {
	assert(_object);
	if (_object->_type != SINGLE) {
		WARNINGF("Destination::enable_ratchets: %s is not a SINGLE destination, ignored", toString().c_str());
		return;
	}
	_object->_ratchets.clear();
	for (const Bytes& prv : privs) {
		if (prv.size() != Type::Identity::RATCHETSIZE/8) continue;
		_object->_ratchets.push_back(prv);
		if (_object->_ratchets.size() >= Type::Destination::RATCHET_COUNT) break;
	}
	_object->_ratchet_persist    = persist;
	_object->_ratchets_enabled   = true;
	/* The loaded rotation time paces the next rotation exactly as if the
	 * process had never stopped; a fresh set (no privs) rotates on the first
	 * announce regardless, and rotate_ratchets() holds against a time ahead
	 * of the clock rather than treating it as expired. */
	_object->_latest_ratchet_time = _object->_ratchets.empty() ? 0 : latest_time;
	/* Cached path responses predate the setting change and would go out with
	 * the wrong context flag. */
	_object->_path_responses.clear();
	/* Info, not debug: which destinations advertise a rotating key is a
	 * security property of the node, and it is a handful of lines at boot. */
	INFOF("Destination::enable_ratchets: %s enabled with %u retained ratchet(s), last rotated %.0f",
	      toString().c_str(), (unsigned)_object->_ratchets.size(), _object->_latest_ratchet_time);
}

void Destination::disable_ratchets() {
	assert(_object);
	_object->_ratchets_enabled = false;
	_object->_ratchets.clear();
	_object->_ratchet_persist = nullptr;
	_object->_latest_ratchet_time = 0;
	_object->_path_responses.clear();
}

bool Destination::rotate_ratchets() {
	assert(_object);
	if (!_object->_ratchets_enabled) return false;
	/* A held rotation time ahead of `now` is a clock still on the pre-sync
	 * epoch after a reboot, and this comparison holds the loaded ratchet until
	 * the clock catches up — a late rotation costs nothing, an early one drops
	 * every message encrypted to the key it retired. */
	double now = Utilities::OS::time();
	if (!_object->_ratchets.empty() &&
	    now < _object->_latest_ratchet_time + (double)Type::Destination::RATCHET_INTERVAL) {
		return false;
	}
	Bytes ratchet;
	try {
		ratchet = Identity::generate_ratchet();
	}
	catch (const std::exception& e) {
		ERRORF("Destination::rotate_ratchets: could not generate a ratchet: %s", e.what());
		return false;
	}
	_object->_ratchets.insert(_object->_ratchets.begin(), ratchet);
	if (_object->_ratchets.size() > Type::Destination::RATCHET_COUNT) {
		_object->_ratchets.resize(Type::Destination::RATCHET_COUNT);
	}
	_object->_latest_ratchet_time = now;
	/* Twice a day per destination, and the one line that says forward secrecy
	 * is actually turning over — info, so it needs no debug level to see. */
	INFOF("Destination::rotate_ratchets: %s rotated to ratchet %s (%u retained)",
	      toString().c_str(),
	      Identity::ratchet_id(Identity::ratchet_public_bytes(ratchet)).toHex().c_str(),
	      (unsigned)_object->_ratchets.size());
	if (_object->_ratchet_persist) _object->_ratchet_persist(_object->_ratchets, now);
	return true;
}

Bytes Destination::latest_ratchet() const {
	assert(_object);
	if (!_object->_ratchets_enabled || _object->_ratchets.empty()) return {Bytes::NONE};
	try {
		return Identity::ratchet_public_bytes(_object->_ratchets.front());
	}
	catch (const std::exception& e) {
		ERRORF("Destination::latest_ratchet: %s", e.what());
		return {Bytes::NONE};
	}
}

/*
Encrypts information for ``RNS.Destination.SINGLE`` or ``RNS.Destination.GROUP`` type destination.

:param plaintext: A *bytes-like* containing the plaintext to be encrypted.
:raises: ``ValueError`` if destination does not hold a necessary key for encryption.
*/
/*virtual*/ const Bytes Destination::encrypt(const Bytes& data) {
	assert(_object);
	TRACE("Destination::encrypt: encrypting data...");

	if (_object->_type == PLAIN) {
		return data;
	}

	if (_object->_type == SINGLE && _object->_identity) {
		/* Encrypt to the ratchet this destination last announced when we hold
		 * one — that is the whole of forward secrecy for traffic outside a
		 * Link. A peer that announces none, or whose announce we no longer
		 * hold, gets the identity key as before; the receiver trial-decrypts
		 * either way, so there is nothing to negotiate. */
		return _object->_identity.encrypt(data, Identity::get_ratchet(_object->_hash));
	}

	/* A GROUP destination's symmetric key is not implemented here, so its
	 * packets cannot be encrypted. Refuse, as canon refuses a GROUP
	 * destination without its key, rather than fall through to the
	 * plaintext returned below: rnsd lets a host ask for a GROUP
	 * destination, and its packets went on the air in the clear. */
	if (_object->_type == GROUP) {
		throw std::invalid_argument("GROUP destinations cannot be encrypted by this stack: refusing to send plaintext");
	}

// TODO
/*
	if (_object->_type == GROUP {
		if hasattr(self, "prv") and self.prv != None:
			try:
				return self.prv.encrypt(plaintext)
			except Exception as e:
				RNS.log("The GROUP destination could not encrypt data", RNS.LOG_ERROR)
				RNS.log("The contained exception was: "+str(e), RNS.LOG_ERROR)
		else:
			raise ValueError("No private key held by GROUP destination. Did you create or load one?")
	}
*/

	// CBA Reference implementation does not handle this default case
	// CBA TODO Determine of returning plaintext is appropriate here (for now it's necessary for PROOF packets)
	return data;
}

/*
Decrypts information for ``RNS.Destination.SINGLE`` or ``RNS.Destination.GROUP`` type destination.

:param ciphertext: *Bytes* containing the ciphertext to be decrypted.
:raises: ``ValueError`` if destination does not hold a necessary key for decryption.
*/
/*virtual*/ const Bytes Destination::decrypt(const Bytes& data) {
	assert(_object);
	TRACE("Destination::decrypt: decrypting data...");

	if (_object->_type == PLAIN) {
		return data;
	}

	if (_object->_type == SINGLE && _object->_identity) {
		return _object->_identity.decrypt(data, _object->_ratchets);
	}

/*
	if (_object->_type == GROUP) {
		if hasattr(self, "prv") and self.prv != None:
			try:
				return self.prv.decrypt(ciphertext)
			except Exception as e:
				RNS.log("The GROUP destination could not decrypt data", RNS.LOG_ERROR)
				RNS.log("The contained exception was: "+str(e), RNS.LOG_ERROR)
		else:
			raise ValueError("No private key held by GROUP destination. Did you create or load one?")
	}
*/
	// MOCK
	return {Bytes::NONE};
}

/*
Signs information for ``RNS.Destination.SINGLE`` type destination.

:param message: *Bytes* containing the message to be signed.
:returns: A *bytes-like* containing the message signature, or *None* if the destination could not sign the message.
*/
/*virtual*/ const Bytes Destination::sign(const Bytes& message) {
	assert(_object);
	if (_object->_type == SINGLE && _object->_identity) {
		return _object->_identity.sign(message);
	}
	return {Bytes::NONE};
}

bool Destination::has_link(const Link& link) {
	assert(_object);
	return (_object->_links.count(link) > 0);
}

void Destination::remove_link(const Link& link) {
	assert(_object);
	_object->_links.erase(link);
}
