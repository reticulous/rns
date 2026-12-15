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

#include "Link.h"

#include "LinkData.h"
#include "Resource.h"
#include "Reticulum.h"
#include "Transport.h"
#include "Packet.h"
#include "Log.h"
#include "Cryptography/Ed25519.h"
#include "Cryptography/X25519.h"
#include "Cryptography/HKDF.h"
#include "Cryptography/Token.h"
#include "Cryptography/Random.h"
#include "Cryptography/Stamps.h"
#include "Utilities/OS.h"

#define MSGPACK_DEBUGLOG_ENABLE 0
#include <MsgPack.h>

#include <math.h>

#include <algorithm>

using namespace RNS;
using namespace RNS::Type::Link;
using namespace RNS::Cryptography;
using namespace RNS::Utilities;

static constexpr double RTT_SEND_ALLOWANCE = 0.02;   /* s */

/*static*/ uint8_t Link::resource_strategies = ACCEPT_NONE | ACCEPT_APP | ACCEPT_ALL;

/*static*/ std::set<link_mode> Link::ENABLED_MODES = {MODE_AES256_CBC};
/*static*/ link_mode Link::MODE_DEFAULT = MODE_AES256_CBC;

Link::Link(const Destination& destination /*= {Type::NONE}*/, Callbacks::established established_callback /*= nullptr*/, Callbacks::closed closed_callback /*= nullptr*/, const Destination& owner /*= {Type::NONE}*/, const Bytes& peer_pub_bytes /*= {Bytes::NONE}*/, const Bytes& peer_sig_pub_bytes /*= {Bytes::NONE}*/, link_mode mode /*= MODE_DEFAULT*/, const Bytes& prv_bytes /*= {Bytes::NONE}*/, const Bytes& sig_prv_bytes /*= {Bytes::NONE}*/) :
	_object(new LinkData(destination))
{
	assert(_object);

	_object->_owner = owner;
	_object->_mode = mode;

	if (destination && destination.type() != Type::Destination::SINGLE) {
		throw std::logic_error("Links can only be established to the \"single\" destination type");
	}

	if (!destination) {
		_object->_initiator = false;
		_object->_prv     = Cryptography::X25519PrivateKey::generate();
		// CBA BUG: not checking for owner
		if (_object->_owner) {
			_object->_sig_prv = _object->_owner.identity().sig_prv();
		}
	}
	else {
		_object->_initiator = true;
		_object->_expected_hops = Transport::hops_to(_object->_destination.hash());
		_object->_establishment_timeout = Reticulum::get_instance().get_first_hop_timeout(destination.hash());
		/* Spangap fork: per-hop establishment-timeout grace on the initiator
		 * side (backport of upstream attermann/microReticulum 032c751,
		 * commit 35bb40e by @ronandi). Without it a multi-hop link can time
		 * out mid-establishment: get_first_hop_timeout() budgets only the
		 * first hop. The recipient side already applied this grace (below,
		 * using packet.hops()); reuse _expected_hops rather than a second
		 * hops_to() call. */
		_object->_establishment_timeout += Type::Link::ESTABLISHMENT_TIMEOUT_PER_HOP
			* std::max((uint8_t)1, _object->_expected_hops);
		/* Keys the embedder searched for so the request carries a stamp. */
		if (prv_bytes && sig_prv_bytes) {
			_object->_prv     = Cryptography::X25519PrivateKey::from_private_bytes(prv_bytes);
			_object->_sig_prv = Cryptography::Ed25519PrivateKey::from_private_bytes(sig_prv_bytes);
		}
		else {
			_object->_prv     = Cryptography::X25519PrivateKey::generate();
			_object->_sig_prv = Cryptography::Ed25519PrivateKey::generate();
		}
	}

	_object->_pub           = _object->_prv->public_key();
	_object->_pub_bytes     = _object->_pub->public_bytes();
	TRACEF("Link::load_private_key: pub bytes:     %s", _object->_pub_bytes.toHex().c_str());

	_object->_sig_pub       = _object->_sig_prv->public_key();
	_object->_sig_pub_bytes = _object->_sig_pub->public_bytes();
	TRACEF("Link::load_private_key: sig pub bytes: %s", _object->_sig_pub_bytes.toHex().c_str());

	if (!peer_pub_bytes) {
		_object->_peer_pub = nullptr;
		_object->_peer_pub_bytes = nullptr;
	}
	else {
		load_peer(peer_pub_bytes, peer_sig_pub_bytes);
	}

	if (established_callback) {
		set_link_established_callback(established_callback);
	}

	if (closed_callback) {
		set_link_closed_callback(closed_callback);
	}

	if (_object->_initiator) {
		Bytes signalling_bytes;
		uint16_t nh_hw_mtu = Transport::next_hop_interface_hw_mtu(destination.hash());
		if (RNS::Reticulum::link_mtu_discovery() && nh_hw_mtu) {
			signalling_bytes = Link::signalling_bytes(nh_hw_mtu, _object->_mode);
			DEBUGF("Signalling link MTU of %d for link", nh_hw_mtu);
		}
		else {
			signalling_bytes = Link::signalling_bytes(RNS::Type::Reticulum::MTU, _object->_mode);
		}
		TRACEF("Establishing link with mode %d", _object->_mode);
        //p self.request_data = self.pub_bytes+self.sig_pub_bytes+signalling_bytes
		_object->_request_data = _object->_pub_bytes + _object->_sig_pub_bytes + signalling_bytes;
		_object->_packet = Packet(destination, _object->_request_data, RNS::Type::Packet::LINKREQUEST);
		_object->_packet.pack();
		_object->_establishment_cost += _object->_packet.raw().size();
		set_link_id(_object->_packet);
		Transport::register_link(*this);
		_object->_request_time = OS::time();
		start_watchdog();
		_object->_packet.send();
		had_outbound();
		DEBUGF("Link request %s sent to %s", _object->_link_id.toHex().c_str(), _object->_destination.toString().c_str());
		TRACEF("Establishment timeout is %f for link request %s", _object->_establishment_timeout, _object->_link_id.toHex().c_str());
	}

	// CBA LINK
	//_object->_link_destination = Destination({Type::NONE}, Type::Destination::OUT, Type::Destination::LINK, hash());
	//_object->_link_destination.link_id(_object->_link_id);

	MEM("Link object created");
}


/*static*/ Bytes Link::signalling_bytes(uint16_t mtu, link_mode mode) {
	//p if not mode in Link.ENABLED_MODES: raise TypeError(f"Requested link mode {Link.MODE_DESCRIPTIONS[mode]} not enabled")
	//if (!(mode & ENABLED_MODES)) throw std::runtime_error("Requested link mode "+std::to_string(mode)+" not enabled");
	if (Link::ENABLED_MODES.find(mode) == Link::ENABLED_MODES.end()) throw std::runtime_error("Requested link mode "+std::to_string(mode)+" not enabled");
	//p signalling_value = (mtu & Link.MTU_BYTEMASK)+(((mode<<5) & Link.MODE_BYTEMASK)<<16)
	//p return struct.pack(">I", signalling_value)[1:]
	uint32_t signalling_value = OS::portable_htonl((mtu & MTU_BYTEMASK)+(((mode<<5) & MODE_BYTEMASK)<<16));
	Bytes data(((uint8_t*)&signalling_value)+1, 3);
	return data;
}

/*static*/ uint16_t Link::mtu_from_lr_packet(const Packet& packet) {
	if (packet.data().size() == ECPUBSIZE+LINK_MTU_SIZE) {
		return ((packet.data()[ECPUBSIZE] << 16) + (packet.data()[ECPUBSIZE+1] << 8) + (packet.data()[ECPUBSIZE+2])) & MTU_BYTEMASK;
	}
	return 0;
}

/*static*/ uint16_t Link::mtu_from_lp_packet(const Packet& packet) {
	//p if len(packet.data) == RNS.Identity.SIGLENGTH//8+Link.ECPUBSIZE//2+Link.LINK_MTU_SIZE:
	if (packet.data().size() == RNS::Type::Identity::SIGLENGTH/8+ECPUBSIZE/2+LINK_MTU_SIZE) {
		Bytes mtu_bytes = packet.data().mid(RNS::Type::Identity::SIGLENGTH/8+ECPUBSIZE/2, LINK_MTU_SIZE);
		return ((mtu_bytes[0] << 16) + (mtu_bytes[1] << 8) + (mtu_bytes[2])) & MTU_BYTEMASK;
	}
	return 0;
}

/*static*/ uint8_t Link::mode_byte(link_mode mode) {
	//p if mode in Link.ENABLED_MODES: return (mode << 5) & Link.MODE_BYTEMASK
	if (Link::ENABLED_MODES.find(mode) != Link::ENABLED_MODES.end()) return (mode << 5) & MODE_BYTEMASK;
	throw std::runtime_error("Requested link mode {mode} not enabled");
}

/*static*/ link_mode Link::mode_from_lr_packet(const Packet& packet) {
	if (packet.data().size() > ECPUBSIZE) {
		link_mode mode = static_cast<link_mode>((packet.data()[ECPUBSIZE] & MODE_BYTEMASK) >> 5);
		return mode;
	}
	return Link::MODE_DEFAULT;
}

/*static*/ link_mode Link::mode_from_lp_packet(const Packet& packet) {
	if (packet.data().size() > RNS::Type::Identity::SIGLENGTH/8+ECPUBSIZE/2) {
		link_mode mode = static_cast<link_mode>(packet.data()[RNS::Type::Identity::SIGLENGTH/8+ECPUBSIZE/2] >> 5);
		return mode;
	}
	return Link::MODE_DEFAULT;
}

/*static*/ Bytes Link::link_id_from_lr_packet(const Packet& packet) {
	Bytes hashable_part = packet.get_hashable_part();
	if (packet.data().size() > ECPUBSIZE) {
		size_t diff = packet.data().size() - ECPUBSIZE;
		//p hashable_part = hashable_part[:-diff]
		hashable_part = hashable_part.left(hashable_part.size() - diff);
	}
	return RNS::Identity::truncated_hash(hashable_part);
}

/*static*/ Link Link::validate_request( const Destination& owner, const Bytes& data, const Packet& packet) {
	if (data.size() == ECPUBSIZE || data.size() == ECPUBSIZE + LINK_MTU_SIZE) {
		try {
			/* Spangap fork: a link request's stamp is its X25519 key, hashed with
			 * our destination and the requester's Ed25519 key. Checked before a
			 * Link is built, so a request that fails costs one hash. */
			if (Transport::stamps_enforce()) {
				uint32_t cost = Stamps::cost_fp(Transport::link_cost(), Stamps::LINK_COST_CAP);
				Bytes material = owner.hash() + data.mid(ECPUBSIZE/2, ECPUBSIZE/2);
				if (!Stamps::valid(material.data(), material.size(), data.data(), ECPUBSIZE/2, cost)) {
					Transport::count_stamp_reject();
					DEBUGF("Link request for %s with insufficient stamp value %.2f, ignored", owner.hash().toHex().c_str(),
					       Stamps::cost_of(Stamps::value(material.data(), material.size(), data.data(), ECPUBSIZE/2)));
					return {Type::NONE};
				}
			}
			Link link({Type::NONE}, nullptr, nullptr, owner, data.left(ECPUBSIZE/2), data.mid(ECPUBSIZE/2, ECPUBSIZE/2));
			link.set_link_id(packet);

			/* A link id is the hash of the request that made it, so a
			 * RETRANSMITTED request — the initiator never saw our proof, or the
			 * duplicate filter dropped the hash it was suppressing by — names a
			 * link we already hold. Building a second one would give it its own
			 * ephemeral keys and send a second, different proof: the sets are
			 * keyed by object address, not by link id, so both survive, inbound
			 * data is delivered to BOTH, and whichever one the initiator did not
			 * key on logs "Token HMAC was invalid" for every packet until the
			 * session ends. Answer the retransmission the only way that is
			 * idempotent — re-prove the link that already exists. */
			RNS::Link existing = Transport::find_active_link(link.link_id());
			if (existing) {
				if (existing.status() != Type::Link::ACTIVE) {
					DEBUGF("Repeated link request %s, re-proving the existing link", link.link_id().toHex().c_str());
					existing.prove();
				}
				else {
					DEBUGF("Repeated link request %s for an active link, ignored", link.link_id().toHex().c_str());
				}
				return {Type::NONE};
			}

			if (data.size() == ECPUBSIZE + LINK_MTU_SIZE) {
				DEBUG("Link request includes MTU signalling"); // TODO: Remove debug
				try {
					uint16_t mtu = mtu_from_lr_packet(packet);
					uint16_t use_mtu = (mtu != 0) ? mtu : Type::Reticulum::MTU;
					// Clamp to base MTU unless this build's transports
					// actually support discovery — they don't (tcp HDLC
					// caps at 500 B); a larger link MTU makes the peer
					// chunk Resources too big for our own wire.
					if (!RNS::Reticulum::link_mtu_discovery() &&
					    use_mtu > Type::Reticulum::MTU)
						use_mtu = Type::Reticulum::MTU;
					link.mtu(use_mtu);
				}
				catch (const std::exception& e) {
					ERRORF("An error ocurred while validating link request %s", link.link_id().toHex().c_str());
					link.mtu(Type::Reticulum::MTU);
				}
			}

			link.mode(mode_from_lr_packet(packet));

			/* The mode byte is the peer's to choose; the modes we run are ours.
			 * Anything outside ENABLED_MODES is refused here, before handshake()
			 * derives keys for a mode it has no key length for. */
			if (Link::ENABLED_MODES.find(link.get_mode()) == Link::ENABLED_MODES.end()) {
				DEBUGF("Link request %s asks for link mode %d, which is not enabled; ignored", link.link_id().toHex().c_str(), link.get_mode());
				return {Type::NONE};
			}

			// TODO: Remove debug
			DEBUGF("Incoming link request with mode %d", link.get_mode());

			link.update_mdu();
			link.destination(packet.destination());
			link.establishment_timeout(ESTABLISHMENT_TIMEOUT_PER_HOP * std::max((uint8_t)1, packet.hops()) + KEEPALIVE);
			link.establishment_cost(link.establishment_cost() + packet.raw().size());
			VERBOSEF("Validating link request %s", link.link_id().toHex().c_str());
            TRACEF("Link MTU configured to %d", link.mtu());
			TRACEF("Establishment timeout is %f for incoming link request %s", link.establishment_timeout(), link.link_id().toHex().c_str());
			link.handshake();
			link.attached_interface(packet.receiving_interface());
			link._object->_request_hops = packet.hops();
			link.prove();
			link.request_time(OS::time());
			Transport::register_link(link);
			link.last_inbound(OS::time());
			link.start_watchdog();
			
			DEBUGF("Incoming link request %s accepted", link.toString().c_str());
			return link;
		}
		catch (const std::exception& e) {
			VERBOSEF("Validating link request failed, exception: %s", e.what());
			return {Type::NONE};
		}
	}
	else {
		DEBUGF("Invalid link request payload size (%lu), dropping request", data.size());
		return {Type::NONE};
	}
}

void Link::load_peer(const Bytes& peer_pub_bytes, const Bytes& peer_sig_pub_bytes) {
	assert(_object);
	_object->_peer_pub_bytes = peer_pub_bytes;
	_object->_peer_pub = Cryptography::X25519PublicKey::from_public_bytes(_object->_peer_pub_bytes);

	_object->_peer_sig_pub_bytes = peer_sig_pub_bytes;
	_object->_peer_sig_pub = Cryptography::Ed25519PublicKey::from_public_bytes(_object->_peer_sig_pub_bytes);

	// CBA TODO Determine the purpose of the following.
	// X25519PublicKey does not have a member "curve" and this is not accessed anywhere
/*
	if not hasattr(self.peer_pub, "curve") {
		self.peer_pub.curve = CURVE;
	}
*/
}

void Link::set_link_id(const Packet& packet) {
	assert(_object);
	_object->_link_id = Link::link_id_from_lr_packet(packet);
	_object->_hash = _object->_link_id;
}

void Link::handshake() {
	assert(_object);
	if (_object->_status == Type::Link::PENDING && _object->_prv) {
		_object->_status = Type::Link::HANDSHAKE;
		_object->_shared_key = _object->_prv->exchange(_object->_peer_pub_bytes);

		uint16_t derived_key_length;
		if (_object->_mode == RNS::Type::Link::MODE_AES128_CBC) derived_key_length = 32;
		else if (_object->_mode == RNS::Type::Link::MODE_AES256_CBC) derived_key_length = 64;
		else throw std::invalid_argument("Invalid link mode "+std::to_string(_object->_mode)+" on "+toString());

		_object->_derived_key = Cryptography::hkdf(
			derived_key_length,
			_object->_shared_key,
			get_salt(),
			get_context()
		);
	}
	else {
		ERRORF("Handshake attempt on %s with invalid state %d", toString().c_str(), _object->_status);
	}
}

void Link::prove() {
	assert(_object);
	DEBUGF("Link %s requesting proof", link_id().toHex().c_str());
	Bytes signalling_bytes = Link::signalling_bytes(_object->_mtu, _object->_mode);
	Bytes signed_data = _object->_link_id + _object->_pub_bytes + _object->_sig_pub_bytes + signalling_bytes;
	const Bytes signature(_object->_owner.identity().sign(signed_data));

	Bytes proof_data = signature + _object->_pub_bytes + signalling_bytes;
	// CBA LINK
	// CBA TODO: Determine which approach is better, passing liunk to packet or passing _link_destination
	Packet proof(*this, proof_data, Type::Packet::PROOF, Type::Packet::LRPROOF);
	proof.send();
	_object->_establishment_cost += proof.raw().size();
	_object->_proof_sent_at = OS::time();
	had_outbound();
}

/* The responder's side of handshake repair. Its proof is the one packet of the
 * handshake it sends, and the RTT packet is the answer to it, so it waits the
 * round trip over the hops the request travelled
 * (Transport::handshake_repair_wait) and then proves once more. A signature
 * over the same link id and keys is the same bytes, so a relay that already
 * passed the first copy passes this one exactly as it did, and an initiator
 * that did get it answers with its RTT packet again. An RTT packet arriving
 * within one more wait after that proof counts as a repair that helped. */
bool Link::proof_repair_armed() const {
	assert(_object);
	return !_object->_initiator && _object->_status == Type::Link::HANDSHAKE &&
	       !_object->_proof_repaired && _object->_proof_sent_at > 0;
}

bool Link::proof_repair_due(double now) const {
	if (!proof_repair_armed()) return false;
	return now >= _object->_proof_sent_at
	              + Transport::handshake_repair_wait(_object->_request_hops, _object->_attached_interface);
}

void Link::repair_proof() {
	assert(_object);
	_object->_proof_repaired = true;
	DEBUGF("Link %s: no RTT packet %.1fs after the link proof, proving once more",
		link_id().toHex().c_str(), OS::time() - _object->_proof_sent_at);
	prove();
	Transport::count_link_repair();
}

void Link::prove_packet(const Packet& packet) {
	assert(_object);
	DEBUGF("Link %s proving packet", link_id().toHex().c_str());
	const Bytes signature(sign(packet.packet_hash()));
	// TODO: Hardcoded as explicit proof for now
	// if RNS.Reticulum.should_use_implicit_proof():
	//   proof_data = signature
	// else:
	//   proof_data = packet.packet_hash + signature
	Bytes proof_data = packet.packet_hash() + signature;

	Packet proof(*this, proof_data, Type::Packet::PROOF);
	proof.send();
	had_outbound();
}

void Link::validate_proof(const Packet& packet) {
	assert(_object);
	DEBUGF("Link %s validating proof", link_id().toHex().c_str());
	try {
		if (_object->_status == Type::Link::PENDING) {
			Bytes packet_data(packet.data());
			TRACEF("Link %s: initiator: %d", toString().c_str(), _object->_initiator);
			TRACEF("Link %s: size: %d", toString().c_str(), packet_data.size());
			Bytes signalling_bytes;
			uint16_t confirmed_mtu = 0;
			link_mode mode = mode_from_lp_packet(packet);
			DEBUGF("Validating link request proof with mode %d", mode);
			if (mode != _object->_mode) throw std::runtime_error("Invalid link mode "+std::to_string(mode)+" in link request proof");
            //p if len(packet.data) == RNS.Identity.SIGLENGTH//8+Link.ECPUBSIZE//2+Link.LINK_MTU_SIZE:
			if (packet_data.size() == Type::Identity::SIGLENGTH/8+ECPUBSIZE/2+RNS::Type::Link::LINK_MTU_SIZE) {
				confirmed_mtu = Link::mtu_from_lp_packet(packet);
				signalling_bytes = Link::signalling_bytes(confirmed_mtu, mode);
				// CBA TODO Determine best way to deal with packet.data() being read-only
				//p packet.data = packet.data[:RNS.Identity.SIGLENGTH//8+Link.ECPUBSIZE//2]
				packet_data = packet_data.left(RNS::Type::Identity::SIGLENGTH/8+ECPUBSIZE/2);
				DEBUGF("Destination confirmed link MTU of %d", confirmed_mtu);
			}
			//p if _object->_initiator and len(packet.data) == RNS.Identity.SIGLENGTH//8+ECPUBSIZE//2:
			if (_object->_initiator && packet_data.size() == Type::Identity::SIGLENGTH/8+ECPUBSIZE/2) {
				//p peer_pub_bytes = packet.data[RNS.Identity.SIGLENGTH//8:RNS.Identity.SIGLENGTH//8+ECPUBSIZE//2]
				const Bytes peer_pub_bytes(packet_data.mid(Type::Identity::SIGLENGTH/8, ECPUBSIZE/2));
				//p peer_sig_pub_bytes = _object->_destination.identity.get_public_key()[ECPUBSIZE//2:ECPUBSIZE]
				const Bytes peer_sig_pub_bytes(_object->_destination.identity().get_public_key().mid(ECPUBSIZE/2, ECPUBSIZE/2));
				TRACEF("Link %s performing handshake", link_id().toHex().c_str());
				load_peer(peer_pub_bytes, peer_sig_pub_bytes);
				handshake();

				_object->_establishment_cost += packet.raw().size();
				Bytes signed_data = _object->_link_id + _object->_peer_pub_bytes + _object->_peer_sig_pub_bytes + signalling_bytes;
				const Bytes signature(packet_data.left(Type::Identity::SIGLENGTH/8));
				
				TRACEF("Link %s validating identity", link_id().toHex().c_str());
				/* A link proof is a frame off the air, and the destination it
				 * names may hold no identity — validate() asserts on one of
				 * those, so without this an unprovable proof is a reboot. */
				if (!_object->_destination.identity()) {
					return;
				}
				if (_object->_destination.identity().validate(signature, signed_data)) {
					if (_object->_status != Type::Link::HANDSHAKE) {
						throw std::runtime_error("Invalid link state for proof validation: " + _object->_status);
					}
					_object->_rtt = OS::time() - _object->_request_time;
					_object->_attached_interface = packet.receiving_interface();
					_object->__remote_identity = _object->_destination.identity();
					if (confirmed_mtu) _object->_mtu = confirmed_mtu;
					else _object->_mtu = RNS::Type::Reticulum::MTU;
					// Never exceed what our interfaces carry.
					if (!RNS::Reticulum::link_mtu_discovery() &&
					    _object->_mtu > RNS::Type::Reticulum::MTU)
						_object->_mtu = RNS::Type::Reticulum::MTU;
					update_mdu();
					_object->_status = Type::Link::ACTIVE;
					_object->_activated_at = OS::time();
					_object->_last_proof = _object->_activated_at;
					update_keepalive();
					Transport::activate_link(*this);
					VERBOSEF("Link %s established with %s, RTT is %.3f s", toString().c_str(), _object->_destination.toString().c_str(), OS::round(_object->_rtt, 3));
					
					//p if _object->_rtt != None and _object->_establishment_cost != None and _object->_rtt > 0 and _object->_establishment_cost > 0:
					if (_object->_rtt != 0.0 && _object->_establishment_cost != 0 && _object->_rtt > 0 and _object->_establishment_cost > 0) {
						_object->_establishment_rate = _object->_establishment_cost / _object->_rtt;
					}

					Transport::mark_alive(_object->_destination.hash());
					send_rtt();

					if (_object->_callbacks._established != nullptr) {
						VERBOSEF("Link %s is established", link_id().toHex().c_str());
						//p thread = threading.Thread(target=_object->_callbacks.link_established, args=(self,))
						//p thread.daemon = True
						//p thread.start()
						_object->_callbacks._established(*this);
					}
				}
				else {
					DEBUGF("Invalid link proof signature received by %s. Ignoring.", toString().c_str());
				}
			}
			else {
				DEBUGF("Failed initiator/size check for link proof signature received by %s. Ignoring.", toString().c_str());
			}
		}
		else if (_object->_initiator &&
		         (_object->_status == Type::Link::ACTIVE || _object->_status == Type::Link::STALE)) {
			/* A repeat of the proof that activated this link: a relay or
			 * the responder resent it because our RTT packet never passed
			 * them. It is answered with the RTT packet again, which is the
			 * whole of the initiator's part in handshake repair — it needs
			 * no timer of its own. The repeat must be the same proof: same
			 * ephemeral key, and a signature by the destination over it. */
			Bytes packet_data(packet.data());
			Bytes signalling_bytes;
			if (packet_data.size() == Type::Identity::SIGLENGTH/8+ECPUBSIZE/2+RNS::Type::Link::LINK_MTU_SIZE) {
				signalling_bytes = Link::signalling_bytes(Link::mtu_from_lp_packet(packet), mode_from_lp_packet(packet));
				packet_data = packet_data.left(RNS::Type::Identity::SIGLENGTH/8+ECPUBSIZE/2);
			}
			if (packet_data.size() != Type::Identity::SIGLENGTH/8+ECPUBSIZE/2 || !_object->_destination.identity()) {
				return;
			}
			if (packet_data.mid(Type::Identity::SIGLENGTH/8, ECPUBSIZE/2) != _object->_peer_pub_bytes) {
				DEBUGF("Link proof for %s carries a different key than the one it was established with. Ignoring.", toString().c_str());
				return;
			}
			Bytes signed_data = _object->_link_id + _object->_peer_pub_bytes + _object->_peer_sig_pub_bytes + signalling_bytes;
			if (_object->_destination.identity().validate(packet_data.left(Type::Identity::SIGLENGTH/8), signed_data)) {
				Transport::mark_alive(_object->_destination.hash());
				DEBUGF("Link %s: link proof repeated, answering with the RTT packet again", link_id().toHex().c_str());
				send_rtt();
				Transport::count_link_repair();
			}
			else {
				DEBUGF("Invalid repeated link proof signature received by %s. Ignoring.", toString().c_str());
			}
		}
	}
	catch (const std::exception& e) {
		_object->_status = Type::Link::CLOSED;
		ERRORF("An error ocurred while validating link request proof on %s.", toString().c_str());
		ERRORF("The contained exception was: %s", e.what());
	}
}

/* The responder takes max(its own measurement, ours) as the link's round trip,
 * and its measurement runs from the request's arrival to this packet's, so it
 * includes our proof validation and this send. It derives its keepalive
 * interval from that and answers a keepalive only once that interval has
 * passed since it last sent anything. Reporting the round trip through to this
 * send (plus an allowance for the send itself) makes the responder adopt our
 * number, so both sides derive the same interval and our keepalives are not
 * ignored as early. Repeats of this packet in handshake repair report the
 * longer span the responder measures then. */
void Link::send_rtt() {
	assert(_object);
	double through_now = OS::time() - _object->_request_time + RTT_SEND_ALLOWANCE;
	if (through_now > _object->_rtt) {
		_object->_rtt = through_now;
		update_keepalive();
	}
	//p rtt_data = umsgpack.packb(self.rtt)
	MsgPack::Packer packer;
	packer.serialize(_object->_rtt);
	Bytes rtt_data(packer.data(), packer.size());
	//p rtt_packet = RNS.Packet(self, rtt_data, context=RNS.Packet.LRRTT)
	Packet rtt_packet(*this, rtt_data, Type::Packet::DATA, Type::Packet::LRRTT);
	rtt_packet.send();
	had_outbound();
}


/*
Identifies the initiator of the link to the remote peer. This can only happen
once the link has been established, and is carried out over the encrypted link.
The identity is only revealed to the remote peer, and initiator anonymity is
thus preserved. This method can be used for authentication.

:param identity: An RNS.Identity instance to identify as.
*/
Packet Link::identify(const Identity& identity) {
	assert(_object);
	DEBUGF("Link %s requesting identity", link_id().toHex().c_str());
	if (_object->_initiator && _object->_status == Type::Link::ACTIVE) {
		const Bytes signed_data(_object->_link_id + identity.get_public_key());
		const Bytes signature(identity.sign(signed_data));
		const Bytes proof_data(identity.get_public_key() + signature);

		Packet proof(*this, proof_data, Type::Packet::DATA, Type::Packet::LINKIDENTIFY);
		proof.send();
		had_outbound();
		return proof;
	}
	return {Type::NONE};
}

/*
Sends a request to the remote peer.

:param path: The request path.
:param response_callback: An optional function or method with the signature *response_callback(request_receipt)* to be called when a response is received. See the :ref:`Request Example<example-request>` for more info.
:param failed_callback: An optional function or method with the signature *failed_callback(request_receipt)* to be called when a request fails. See the :ref:`Request Example<example-request>` for more info.
:param progress_callback: An optional function or method with the signature *progress_callback(request_receipt)* to be called when progress is made receiving the response. Progress can be accessed as a float between 0.0 and 1.0 by the *request_receipt.progress* property.
:param timeout: An optional timeout in seconds for the request. If *None* is supplied it will be calculated based on link RTT.
:returns: A :ref:`RNS.RequestReceipt<api-requestreceipt>` instance if the request was sent, or *False* if it was not.
*/
const RNS::RequestReceipt Link::request(const Bytes& path, const Bytes& data /*= {Bytes::NONE}*/, RequestReceipt::Callbacks::response response_callback /*= nullptr*/, RequestReceipt::Callbacks::failed failed_callback /*= nullptr*/, RequestReceipt::Callbacks::progress progress_callback /*= nullptr*/, double timeout /*= 0.0*/, bool data_packed /*= false*/) {
	assert(_object);
	DEBUGF("Link %s sending request", link_id().toHex().c_str());
	const Bytes request_path_hash(Identity::truncated_hash(path));

	//p unpacked_request = [OS::time(), request_path_hash, data]
	//p packed_request = umsgpack.packb(unpacked_request)
	Bytes packed_request;
	if (data_packed) {
		// data is already a complete msgpack object (a NomadNet
		// {field_*,var_*} map). Build the envelope by hand and splice it as
		// the 3rd array element verbatim, rather than bin-wrapping it.
		std::vector<uint8_t> b;
		MsgPack::detail::pack_array_header(b, 3);
		MsgPack::detail::pack_double(b, OS::time());
		MsgPack::detail::pack_bin(b, request_path_hash.data(), request_path_hash.size());
		b.insert(b.end(), data.data(), data.data() + data.size());
		packed_request = Bytes(b.data(), b.size());
	}
	else {
		MsgPack::Packer packer;
		packer.to_array(OS::time(), request_path_hash, data);
		packed_request = Bytes(packer.data(), packer.size());
	}

	if (timeout == 0.0) {
		timeout = _object->_rtt * _object->_traffic_timeout_factor + Type::Resource::RESPONSE_MAX_GRACE_TIME * 1.125;
	}

	if (packed_request.size() <= MDU) {
		Packet request_packet(*this, packed_request, Type::Packet::DATA, Type::Packet::REQUEST);
		PacketReceipt packet_receipt = request_packet.send();

		if (!packet_receipt) {
			return {Type::NONE};
		}
		else {
			packet_receipt.set_timeout(timeout);
			return RequestReceipt(
				*this,
				packet_receipt,
				{Type::NONE},
				response_callback,
				failed_callback,
				progress_callback,
				timeout,
				packed_request.size()
			);
		}
	}
	else {
		const Bytes request_id(Identity::truncated_hash(packed_request));
		DEBUGF("Sending request %s as resource.", request_id.toHex().c_str());
		Resource request_resource(packed_request, *this, request_id, false, timeout);

		return RequestReceipt(
			*this,
			{Type::NONE},
			request_resource,
			response_callback,
			failed_callback,
			progress_callback,
			timeout,
			packed_request.size()
		);
	}
}


void Link::update_mdu() {
	assert(_object);
	_object->_mdu = _object->_mtu - RNS::Type::Reticulum::HEADER_MAXSIZE - RNS::Type::Reticulum::IFAC_MIN_SIZE;
    //p self.mdu = math.floor((self.mtu-RNS.Reticulum.IFAC_MIN_SIZE-RNS.Reticulum.HEADER_MINSIZE-RNS.Identity.TOKEN_OVERHEAD)/RNS.Identity.AES128_BLOCKSIZE)*RNS.Identity.AES128_BLOCKSIZE - 1
	_object->_mdu = floor((_object->_mtu-RNS::Type::Reticulum::IFAC_MIN_SIZE-RNS::Type::Reticulum::HEADER_MINSIZE-RNS::Type::Identity::TOKEN_OVERHEAD)/RNS::Type::Identity::AES128_BLOCKSIZE)*RNS::Type::Identity::AES128_BLOCKSIZE - 1;
}

void Link::rtt_packet(const Packet& packet) {
	assert(_object);
	DEBUGF("Link %s: processing LRRTT to activate recipient link (status=%d, owner_link_established=%s)",
		toString().c_str(), (int)_object->_status,
		(_object->_owner.callbacks()._link_established != nullptr) ? "set" : "NULL");
	try {
		double measured_rtt = OS::time() - _object->_request_time;
		const Bytes plaintext(decrypt(packet.data()));
		if (plaintext) {
			//p rtt = umsgpack.unpackb(plaintext)
			MsgPack::Unpacker unpacker;
			unpacker.feed(plaintext.data(), plaintext.size());
			double rtt = 0.0;
			unpacker.deserialize(rtt);
			if (!_object->_initiator && _object->_status == Type::Link::HANDSHAKE && _object->_proof_repaired &&
			    OS::time() <= _object->_proof_sent_at
			                  + Transport::handshake_repair_wait(_object->_request_hops, _object->_attached_interface)) {
				Transport::count_link_repair_helped();
			}
			_object->_rtt = std::max(measured_rtt, rtt);
			_object->_status = Type::Link::ACTIVE;
			_object->_activated_at = OS::time();
			update_keepalive();

			//p if _object->_rtt != None and _object->_establishment_cost != None and _object->_rtt > 0 and _object->_establishment_cost > 0:
			if (_object->_rtt != 0.0 && _object->_establishment_cost != 0.0 && _object->_rtt > 0 and _object->_establishment_cost > 0) {
				_object->_establishment_rate = _object->_establishment_cost / _object->_rtt;
			}

			try {
				if (_object->_owner.callbacks()._link_established != nullptr) {
					_object->_owner.callbacks()._link_established(*this);
				}
			}
			catch (const std::exception& e) {
				ERRORF("Error occurred in external link establishment callback. The contained exception was: %s", e.what());
			}
		}
	}
	catch (const std::exception& e) {
		ERRORF("Error occurred while processing RTT packet, tearing down link. The contained exception was: %s", e.what());
		teardown();
	}
}

/* The RTT packet carries only the initiator's measured round trip, nothing
 * the link needs in order to work, so the first packet over the link that
 * decrypts under the handshake key stands in for it: it proves the peer holds
 * the key, and so cannot be spoofed into activating a link. The round trip is
 * then our own estimate. */
void Link::activate_without_rtt() {
	assert(_object);
	DEBUGF("Link %s: no LRRTT seen; activating recipient link on its first packet (status=%d)",
		toString().c_str(), (int)_object->_status);
	_object->_rtt = OS::time() - _object->_request_time;
	_object->_status = Type::Link::ACTIVE;
	_object->_activated_at = OS::time();
	update_keepalive();
	if (_object->_rtt > 0 && _object->_establishment_cost > 0) {
		_object->_establishment_rate = _object->_establishment_cost / _object->_rtt;
	}
	try {
		if (_object->_owner.callbacks()._link_established != nullptr) {
			_object->_owner.callbacks()._link_established(*this);
		}
	}
	catch (const std::exception& e) {
		ERRORF("Error in link establishment callback while activating %s on its first packet: %s", toString().c_str(), e.what());
	}
}

/*
:returns: The data transfer rate at which the link establishment procedure ocurred, in bits per second.
*/
float Link::get_establishment_rate() {
	assert(_object);
	//p if _object->_establishment_rate != None:
	//p 	return _object->_establishment_rate*8
	//p else:
	//p 	return None
	return _object->_establishment_rate*8;
}

/*
:returns: The MTU of an established link.
*/
uint16_t Link::get_mtu() {
	assert(_object);
	if (_object->_status == ACTIVE) {
		return _object->_mtu;
	}
	return 0;
}

/*
:returns: The packet MDU of an established link.
*/
uint16_t Link::get_mdu() {
	assert(_object);
	/* A stale link still carries packets until it is closed, as in RNS. */
	if (_object->_status == ACTIVE || _object->_status == STALE) {
		return _object->_mdu;
	}
	return 0;
}

/*
:returns: The packet expected in-flight data rate of an established link.
*/
float Link::get_expected_rate() {
	assert(_object);
	if (_object->_status == ACTIVE) {
		return _object->_expected_rate;
	}
	return 0.0;
}

/*
:returns: The mode of an established link.
*/
link_mode Link::get_mode() {
	assert(_object);
	return _object->_mode;
}

const Bytes& Link::get_salt() {
	assert(_object);
	return _object->_link_id;
}

const Bytes Link::get_context() {
	return {Bytes::NONE};
}

/*
:returns: The time in seconds since this link was established.
*/
double Link::get_age() {
	assert(_object);
	if (_object->_activated_at) {
		return OS::time() - _object->_activated_at;
	}
	return 0.0;
}

/*
:returns: The time in seconds since last inbound packet on the link. This includes keepalive packets.
*/
double Link::no_inbound_for() {
	assert(_object);
	//p activated_at = _object->_activated_at if _object->_activated_at != None else 0
	double activated_at = _object->_activated_at;
	double last_inbound = std::max(_object->_last_inbound, activated_at);
	return (OS::time() - last_inbound);
}

/*
:returns: The time in seconds since last outbound packet on the link. This includes keepalive packets.
*/
double Link::no_outbound_for() {
	assert(_object);
	return OS::time() - _object->_last_outbound;
}

/*
:returns: The time in seconds since payload data traversed the link. This excludes keepalive packets.
*/
double Link::no_data_for() {
	assert(_object);
	return OS::time() - _object->_last_data;
}

/*
:returns: The time in seconds since activity on the link. This includes keepalive packets.
*/
double Link::inactive_for() {
	assert(_object);
	return std::min(no_inbound_for(), no_outbound_for());
}

/*
:returns: The identity of the remote peer, if it is known. Calling this method will not query the remote initiator to reveal its identity. Returns ``None`` if the link initiator has not already independently called the ``identify(identity)`` method.
*/
const Identity& Link::get_remote_identity() {
	assert(_object);
	return _object->__remote_identity;
}

void Link::had_outbound(bool is_keepalive /*= false*/) {
	assert(_object);
	_object->_last_outbound = OS::time();
	if (!is_keepalive) {
		_object->_last_data = _object->_last_outbound;
	}
}

/*
Closes the link and purges encryption keys. New keys will
be used if a new link to the same destination is established.
*/
void Link::teardown() {
	assert(_object);
	if (_object->_status != Type::Link::PENDING && _object->_status != Type::Link::CLOSED) {
		Packet teardown_packet(*this, _object->_link_id, Type::Packet::DATA, Type::Packet::LINKCLOSE);
		teardown_packet.send();
		had_outbound();
	}
	_object->_status = Type::Link::CLOSED;
	if (_object->_initiator) {
		_object->_teardown_reason = Type::Link::INITIATOR_CLOSED;
	}
	else {
		_object->_teardown_reason = Type::Link::DESTINATION_CLOSED;
	}
	link_closed();
}

void Link::teardown_packet(const Packet& packet) {
	assert(_object);
	// The try covers the DECRYPTION and nothing else. Closing the link runs
	// consumer callbacks and cancels resources; a throw from any of that is not
	// a decryption failure, and reporting it as one sent every reader looking
	// at the wrong half of the problem.
	Bytes plaintext;
	try {
		plaintext = decrypt(packet.data());
	}
	catch (const std::exception& e) {
		ERRORF("Error while decrypting teardown packet from %s. The contained exception was: %s", toString().c_str(), e.what());
		return;
	}
	if (plaintext != _object->_link_id) return;

	_object->_status = Type::Link::CLOSED;
	if (_object->_initiator) {
		_object->_teardown_reason = Type::Link::DESTINATION_CLOSED;
	}
	else {
		_object->_teardown_reason = Type::Link::INITIATOR_CLOSED;
	}
	link_closed();
}

void Link::link_closed() {
	assert(_object);
	// Spangap fork: snapshot the resource sets before cancelling (backport of
	// upstream attermann/microReticulum 032c751). Resource::cancel() fires the
	// _concluded callback, which may erase from _incoming_resources /
	// _outgoing_resources (directly, or now that cancel() on an outbound
	// resource also sends RESOURCE_ICL and concludes) — mutating the set we
	// are iterating would dangle the iterator. Iterate mutable copies (each
	// shares the underlying ResourceData), so the const_cast is also gone.
	// EVERY STEP BELOW HAS TO RUN. A cancel fires the consumer's concluded
	// callback, which is arbitrary code on somebody else's terms; one that
	// throws must not abandon the teardown half way and leave the channel
	// running, the keys in memory and the destination still holding this link.
	// Each resource is cancelled on its own account.
	std::vector<Resource> incoming(_object->_incoming_resources.begin(),
	                               _object->_incoming_resources.end());
	for (auto& resource : incoming) {
		try { resource.cancel(); }
		catch (const std::exception& e) {
			ERRORF("Link %s: cancelling an inbound resource threw: %s",
			       link_id().toHex().c_str(), e.what());
		}
	}
	std::vector<Resource> outgoing(_object->_outgoing_resources.begin(),
	                               _object->_outgoing_resources.end());
	for (auto& resource : outgoing) {
		try { resource.cancel(); }
		catch (const std::exception& e) {
			ERRORF("Link %s: cancelling an outbound resource threw: %s",
			       link_id().toHex().c_str(), e.what());
		}
	}
	if (_object->_channel) {
		_object->_channel._shutdown();
		// Release LinkData's ref to the Channel. The Channel object holds a
		// Link handle (→ LinkData), so keeping it here would be a shared_ptr
		// cycle that never frees. Any consumer that still holds a Channel
		// handle keeps its own (now shut-down) copy alive until it drops it.
		_object->_channel = Channel({Type::NONE});
	}

	_object->_prv.reset();
	_object->_pub.reset();
	_object->_pub_bytes.clear();
	_object->_shared_key.clear();
	_object->_derived_key.clear();

	if (_object->_destination) {
		if (_object->_destination.direction() == Type::Destination::IN) {
			if (_object->_destination.has_link(*this)) {
				_object->_destination.remove_link(*this);
			}
		}
	}

	if (_object->_callbacks._closed) {
		try {
			_object->_callbacks._closed(*this);
		}
		catch (const std::exception& e) {
			ERRORF("Error while executing link closed callback from %s. The contained exception was: %s", toString().c_str(), e.what());
		}
	}
}

// The per-link watchdog is poll-driven, not threaded: Transport::jobs calls
// link_watchdog() on each active link (beside resource_watchdogs()). This
// stub stays as the establishment-time hook so call sites match upstream.
void Link::start_watchdog() {
	//z thread = threading.Thread(target=_object->___watchdog_job)
	//z thread.daemon = True
	//z thread.start()
}

// Poll-driven port of __watchdog_job's ACTIVE/STALE phases (upstream runs
// one thread per link and sleeps between checks; here Transport::jobs calls
// this once per active link). PENDING/HANDSHAKE establishment timeouts are
// enforced by Transport::jobs' half-open reap, so this covers only the
// steady-state phases:
//
//   - The initiator sends a keepalive (0xFF) once nothing has been sent for
//     KEEPALIVE seconds, and once nothing has been received for KEEPALIVE
//     seconds, repeating the latter every quarter interval while inbound
//     stays silent; the responder answers with 0xFE (Link::receive),
//     refreshing the initiator's _last_inbound. The responder never
//     originates keepalives — it only watches for silence.
//   - Either side that sees no inbound for STALE_TIME marks the link STALE
//     and (initiator) sends a final keepalive, then tears the link down
//     after an RTT-scaled grace if still silent. Any inbound packet flips
//     STALE back to ACTIVE in Link::receive.
void Link::link_watchdog() {
	assert(_object);
	const double now = OS::time();

	if (_object->_status == Type::Link::ACTIVE) {
		double last_inbound = std::max(std::max(_object->_last_inbound, _object->_last_proof),
		                               _object->_activated_at);

		const double ka = _object->_keepalive;
		if (now >= last_inbound + ka || now >= _object->_last_outbound + ka) {
			// An upstream responder answers only once it has itself sent
			// nothing for its keepalive interval. A keepalive sent for our
			// outbound silence while the peer still talks to us refreshes
			// its inbound clock but draws no reply, so it must not hold back
			// the one for inbound silence; and while inbound stays silent we
			// repeat every quarter interval (an ignored keepalive does not
			// move the responder's outbound clock), so a responder whose
			// interval is a little longer than ours still answers well
			// before stale.
			bool inbound_due = now >= last_inbound + ka &&
				(_object->_last_keepalive < last_inbound + ka ||
				 now >= _object->_last_keepalive + ka / 4);
			bool outbound_due = now >= _object->_last_outbound + ka;
			bool sent_keepalive = false;
			if (_object->_initiator && (inbound_due || outbound_due)) {
				send_keepalive();
				_object->_last_keepalive = now;
				sent_keepalive = true;
			}

			if (now >= last_inbound + _object->_stale_time) {
				if (_object->_initiator && !sent_keepalive) {
					send_keepalive();
					_object->_last_keepalive = now;
				}
				_object->_stale_deadline = now
					+ _object->_rtt * _object->_keepalive_timeout_factor
					+ Type::Link::STALE_GRACE;
				_object->_status = Type::Link::STALE;
				INFOF("Link %s: stale, nothing heard for %.0fs (keepalive %us, stale %us); closing in %.0fs unless heard from",
				      toString().c_str(), now - last_inbound, (unsigned)_object->_keepalive,
				      (unsigned)_object->_stale_time, _object->_stale_deadline - now);
			}
		}
	}
	else if (_object->_status == Type::Link::STALE) {
		if (now >= _object->_stale_deadline) {
			_object->_status = Type::Link::CLOSED;
			_object->_teardown_reason = Type::Link::TIMEOUT;
			link_closed();
		}
	}
}

/*p TODO

void Link::__watchdog_job() {
	assert(_object);
	while not _object->_status == Type::Link::CLOSED:
		while (_object->_watchdog_lock):
			rtt_wait = 0.025
			if hasattr(self, "rtt") and _object->_rtt:
				rtt_wait = _object->_rtt

			sleep(max(rtt_wait, 0.025))

		if not _object->_status == Type::Link::CLOSED:
			# Link was initiated, but no response
			# from destination yet
			if _object->_status == PENDING:
				next_check = _object->_request_time + _object->_establishment_timeout
				sleep_time = next_check - OS::time()
				if OS::time() >= _object->_request_time + _object->_establishment_timeout:
					RNS.log("Link establishment timed out", RNS.LOG_VERBOSE)
					_object->_status = Type::Link::CLOSED
					_object->_teardown_reason = TIMEOUT
					link_closed()
					sleep_time = 0.001

			elif _object->_status == Type::Link::HANDSHAKE:
				next_check = _object->_request_time + _object->_establishment_timeout
				sleep_time = next_check - OS::time()
				if OS::time() >= _object->_request_time + _object->_establishment_timeout:
					_object->_status = Type::Link::CLOSED
					_object->_teardown_reason = TIMEOUT
					link_closed()
					sleep_time = 0.001

					if _object->_initiator:
						RNS.log("Timeout waiting for link request proof", RNS.LOG_DEBUG)
					else:
						RNS.log("Timeout waiting for RTT packet from link initiator", RNS.LOG_DEBUG)

			elif _object->_status == Type::Link::ACTIVE:
				activated_at = _object->_activated_at if _object->_activated_at != None else 0
				last_inbound = max(max(_object->_last_inbound, _object->_last_proof), activated_at)

				if OS::time() >= last_inbound + _object->_keepalive:
					if _object->_initiator:
						send_keepalive()

					if OS::time() >= last_inbound + _object->_stale_time:
						sleep_time = _object->_rtt * _object->_keepalive_timeout_factor + STALE_GRACE
						_object->_status = STALE
					else:
						sleep_time = _object->_keepalive
				
				else:
					sleep_time = (last_inbound + _object->_keepalive) - OS::time()

			elif _object->_status == STALE:
				sleep_time = 0.001
				_object->_status = Type::Link::CLOSED
				_object->_teardown_reason = TIMEOUT
				link_closed()


			if sleep_time == 0:
				RNS.log("Warning! Link watchdog sleep time of 0!", RNS.LOG_ERROR)
			if sleep_time == None or sleep_time < 0:
				RNS.log("Timing error! Tearing down link "+str(self)+" now.", RNS.LOG_ERROR)
				teardown()
				sleep_time = 0.1

			sleep(sleep_time)

*/

// Adapt the keepalive/stale intervals to the measured RTT (upstream
// __update_keepalive), called wherever _rtt is established — the initiator's
// LRPROOF validation and the responder's RTT packet. The effective interval
// scales linearly with RTT (reaching KEEPALIVE_MAX at KEEPALIVE_MAX_RTT) and
// is clamped to [KEEPALIVE_MIN, KEEPALIVE_MAX]; stale_time follows at
// STALE_FACTOR x keepalive. Without this both stay at the fixed 360/720 s
// defaults, so on a fast link a peer-as-responder — which derives its own
// stale_time from RTT — would reap the link long before our keepalive fired.
/* A delivered packet's round trip, folded into the link's own estimate.
 *
 * Every retry timer that rides this link is a multiple of `rtt()`: a channel
 * envelope's resend deadline, a resource's advertisement and part timeouts, and
 * the receipt timeout that decides whether a proof came back late at all.
 * Establishment measures the round trip once — on a link that was contending
 * for the medium at the time, since that is what establishing it just did — so
 * on a slow interface that single sample sets the pace of everything for the
 * life of the link.
 *
 * Every proof that comes back is another measurement of the same path, so take
 * it: a smoothed estimate at a quarter weight on the newest sample, moving in
 * both directions, because a link that has slowed down needs its timers to
 * lengthen as much as a link that has sped up needs them to tighten. No sample
 * is discarded for having been a retransmission — a resend is re-encrypted and
 * carries a new packet hash, so the proof that matches it is unambiguously the
 * one for that transmission and not for an earlier attempt.
 *
 * The keepalive and stale intervals keep the establishment reading: the peer
 * derives its own from that same handshake and never revises them, and a
 * responder answers a keepalive only once its own interval has passed, so
 * intervals that drifted apart would have keepalives ignored or a link reaped
 * early. */
void Link::rtt_sample(double sample) {
	assert(_object);
	if (sample <= 0.0) return;
	if (_object->_rtt <= 0.0) _object->_rtt = sample;
	else                      _object->_rtt += 0.25 * (sample - _object->_rtt);
}

void Link::update_keepalive() {
	assert(_object);
	double ka = _object->_rtt * ((double)Type::Link::KEEPALIVE_MAX / Type::Link::KEEPALIVE_MAX_RTT);
	if (ka > Type::Link::KEEPALIVE_MAX) ka = Type::Link::KEEPALIVE_MAX;
	if (ka < Type::Link::KEEPALIVE_MIN) ka = Type::Link::KEEPALIVE_MIN;
	_object->_keepalive  = (uint16_t)ceil(ka);
	_object->_stale_time = (uint16_t)(_object->_keepalive * Type::Link::STALE_FACTOR);
}

void Link::send_keepalive() {
	assert(_object);
    //p keepalive_packet = RNS.Packet(self, bytes([0xFF]), context=RNS.Packet.KEEPALIVE)
	RNS::Packet keepalive_packet(*this, Bytes("\xFF"), Type::Packet::DATA, Type::Packet::KEEPALIVE);
	keepalive_packet.send();
	had_outbound(true);
	INFOF("Link %s: keepalive sent (nothing heard for %.0fs)", toString().c_str(), no_inbound_for());
}

void Link::handle_request(const Bytes& request_id, const ResourceRequest& resource_request) {
	assert(_object);
	DEBUGF("Link %s handling request", link_id().toHex().c_str());
	if (_object->_status == Type::Link::ACTIVE) {
		//p requested_at = unpacked_request[0]
		//p path_hash    = unpacked_request[1]
		//p request_data = unpacked_request[2]

		RequestHandler request_handler;
		if (_object->_destination.find_request_handler(resource_request._path_hash, request_handler)) {
			TRACE("Link::handle_request: Found handler");

			bool allowed = false;
			if (request_handler._allow != Type::Destination::ALLOW_NONE) {
				if (request_handler._allow == Type::Destination::ALLOW_LIST) {
					if (_object->__remote_identity && request_handler._allowed_list.count(_object->__remote_identity.hash()) > 0) {
						allowed = true;
					}
				}
				else if (request_handler._allow == Type::Destination::ALLOW_ALL) {
					allowed = true;
				}
			}

			if (allowed) {
				DEBUGF("Handling request %s for: %s", request_id.toHex().c_str(), request_handler._path.toString().c_str());
				//p if len(inspect.signature(response_generator).parameters) == 5:
				//p 	response = response_generator(path, request_data, request_id, _object->__remote_identity, requested_at)
				//p elif len(inspect.signature(response_generator).parameters) == 6:
				//p 	response = response_generator(path, request_data, request_id, _object->_link_id, _object->__remote_identity, requested_at)
				//p else:
				//p 	raise TypeError("Invalid signature for response generator callback")
				Bytes response(request_handler._response_generator(request_handler._path, resource_request._request_data, request_id, _object->_link_id, _object->__remote_identity, resource_request._requested_at));

				if (response) {
					//p packed_response = umsgpack.packb([request_id, response])
					// The generator's return value is an already-packed msgpack
					// OBJECT, spliced verbatim as the 2nd element — the inbound
					// mirror of request()'s data_packed path above. Reference RNS
					// packs whatever the handler returned, and for the handlers
					// that matter (/path answers a list of dicts, /status a list
					// whose head is a dict) that is a structure, not a blob.
					// bin-wrapping it here would hand a stock rnstatus a byte
					// string where it unpacks a list, and it would fail with no
					// diagnosis on either side.
					std::vector<uint8_t> b;
					MsgPack::detail::pack_array_header(b, 2);
					MsgPack::detail::pack_bin(b, request_id.data(), request_id.size());
					b.insert(b.end(), response.data(), response.data() + response.size());
					Bytes packed_response(b.data(), b.size());

					if (packed_response.size() <= MDU) {
						//p RNS.Packet(self, packed_response, Type::Packet::DATA, context = Type::Packet::RESPONSE).send()
						RNS::Packet response_packet(*this, packed_response, Type::Packet::DATA, Type::Packet::RESPONSE);
						response_packet.send();
					}
					else {
						// A response too large for a packet goes as a Resource,
						// FLAGGED AS ONE and carrying the request id — that is
						// what makes the receiver route it to the pending
						// request rather than to its generic resource callback.
						//
						// The five-argument form is deliberate. Bytes has a
						// non-explicit operator bool, so a four-argument call
						// binds to the OTHER constructor with request_id
						// silently read as `advertise` and is_response left
						// false: the response then advertises as an ordinary
						// resource, and every consumer that asked a question
						// larger than the MDU gets its answer handed to the
						// resource port instead, where nothing is waiting for
						// it.
						//
						// It does not need holding: _init_outbound registers
						// every outbound resource with the link, which is what
						// keeps the transfer alive past this scope.
						RNS::Resource(packed_response, *this, request_id,
						              /*is_response=*/true, /*timeout=*/0.0);
					}
				}
			}
			else {
				std::string identity_string;
				if (get_remote_identity()) {
					identity_string = get_remote_identity().toString();
				}
				else {
					identity_string = "<Unknown>";
				}
				DEBUGF("Request %s from %s not allowed for: %s", request_id.toHex().c_str(), identity_string.c_str(), request_handler._path.toString().c_str());
			}
		}
	}
}

void Link::handle_response(const Bytes& request_id, const Bytes& response_data, size_t response_size, size_t response_transfer_size) {
	assert(_object);
	if (_object->_status == Type::Link::ACTIVE) {
		RNS::RequestReceipt remove = {Type::NONE};
		for (RNS::RequestReceipt pending_request : _object->_pending_requests) {
			if (pending_request.request_id() == request_id) {
				remove = pending_request;
				try {
					pending_request.response_size(response_size);
					//if (pending_request.response_transfer_size == 0) {
					//	pending_request.response_transfer_size = 0;
					//}
					pending_request.response_transfer_size(pending_request.response_transfer_size() + response_transfer_size);
					pending_request.response_received(response_data);
				}
				catch (const std::exception& e) {
					ERRORF("Error occurred while handling response. The contained exception was: %s", e.what());
				}
				break;
			}
		}
		if (remove) {
			if (_object->_pending_requests.count(remove) > 0) {
				_object->_pending_requests.erase(remove);
			}
		}
	}
}

void Link::request_resource_concluded(const Resource& resource) {
	assert(_object);
	if (resource.status() == Type::Resource::COMPLETE) {
		//p packed_request = resource.data().read()
		Bytes packed_request = resource.data();
		//p unpacked_request = umsgpack.unpackb(packed_request)
		MsgPack::Unpacker unpacker;
		unpacker.feed(packed_request.data(), packed_request.size());
		// CBA TODO OPTIMIZE MSGPACK
		double requested_at;
		MsgPack::bin_t<uint8_t> path_hash;
		MsgPack::bin_t<uint8_t> request_data;
		unpacker.from_request(requested_at, path_hash, request_data);
		ResourceRequest resource_request;
		resource_request._requested_at = requested_at;
		resource_request._path_hash = path_hash;
		resource_request._request_data = request_data;
        //p request_id        = RNS.Identity.truncated_hash(packed_request)
		Bytes request_id(Identity::truncated_hash(resource.data()));
		//p request_data = unpacked_request

		//p handle_request(request_id, request_data)
		handle_request(request_id, resource_request);
	}
	else {
		DEBUGF("Incoming request resource failed with status: %d", resource.status());
	}
}

void Link::response_resource_concluded(const Resource& resource) {
	assert(_object);
	if (resource.status() == Type::Resource::COMPLETE) {
		//p packed_response = resource.data.read()
		Bytes packed_response = resource.data();
		//p unpacked_response = umsgpack.unpackb(packed_response)
		//p request_id        = unpacked_response[0]
		//p response_data     = unpacked_response[1]
		MsgPack::Unpacker unpacker;
		unpacker.feed(packed_response.data(), packed_response.size());
		MsgPack::bin_t<uint8_t> request_id;
		MsgPack::bin_t<uint8_t> response_data;
		unpacker.from_response(request_id, response_data);

		handle_response(request_id, response_data, resource.total_size(), resource.size());
	}
	else {
		DEBUGF("Incoming response resource failed with status: %d", resource.status());
		// request_timed_out() erases the receipt from _pending_requests, so we
		// must NOT keep iterating the set afterwards (that invalidates the
		// range-for's iterator → reads a freed/NONE receipt → assert). request_id
		// is unique: find the match, then act + break.
		RNS::RequestReceipt match = {Type::NONE};
		for (RNS::RequestReceipt pending_request : _object->_pending_requests) {
			if (pending_request && pending_request.request_id() == resource.request_id()) {
				match = pending_request;
				break;
			}
		}
		if (match) match.request_timed_out({Type::NONE});
	}
}


/*z
"""
Get the ``Channel`` for this link.

:return: ``Channel`` object
"""
*/
Channel Link::get_channel() {
	assert(_object);
	if (!_object->_channel) {
		_object->_channel = Channel(*this);
	}
	return _object->_channel;
}

/*
void Link::receive(const Packet& packet) {
}
*/
void Link::receive(const Packet& packet) {
	assert(_object);
	_object->_watchdog_lock = true;
	if (_object->_status != Type::Link::CLOSED && !(_object->_initiator && packet.context() == Type::Packet::KEEPALIVE && packet.data() == "\xFF")) {
		if (packet.receiving_interface() != _object->_attached_interface) {
			/* Partners flip interfaces mid-link: a TCP reconnect yields a new
			 * iface impl (same name, different ptr), and a multi-path peer's
			 * traffic may start arriving via a different hop entirely. Neither
			 * is hostile — link payloads authenticate under the link token —
			 * so process the packet instead of dropping it. Outbound link
			 * traffic is pinned to _attached_interface (Transport::outbound),
			 * so follow the peer by re-pinning — but only when the packet
			 * proves knowledge of the link key via a successful token decrypt.
			 * Keepalives, resource parts and proofs are not token-encrypted:
			 * they are handled below but never move the pin, so an observer
			 * replaying the on-air link_id cannot steer our traffic. The trial
			 * decrypt duplicates the one in the context handler, but only for
			 * the rare packet that arrives on a non-pinned interface. */
			bool repin = false;
			if (packet.packet_type() == Type::Packet::DATA
			    && packet.context() != Type::Packet::KEEPALIVE
			    && packet.context() != Type::Packet::RESOURCE) {
				repin = (bool)decrypt(packet.data());
			}
			if (repin) {
				INFOF("Link %s: peer now reaches us via %s (was %s) — re-pinning",
					toString().c_str(),
					packet.receiving_interface() ? packet.receiving_interface().toString().c_str() : "<none>",
					_object->_attached_interface ? _object->_attached_interface.toString().c_str() : "<none>");
				_object->_attached_interface = packet.receiving_interface();
			}
			else {
				DEBUGF("Link %s: packet on non-pinned interface %s (pinned %s, type=%d ctx=%d) — handled without re-pin",
					toString().c_str(),
					packet.receiving_interface() ? packet.receiving_interface().toString().c_str() : "<none>",
					_object->_attached_interface ? _object->_attached_interface.toString().c_str() : "<none>",
					(int)packet.packet_type(), (int)packet.context());
			}
		}
		{
			_object->_last_inbound = OS::time();
			/* Our link's destination is the peer; on a link we accepted it is
			 * our own, and the peer has no address until it identifies. */
			if (_object->_initiator) {
				Transport::mark_alive(_object->_destination.hash());
			}
			if (packet.context() != Type::Packet::KEEPALIVE) {
				_object->_last_data = _object->_last_inbound;
			}
			_object->_rx += 1;
			_object->_rxbytes += packet.data().size();
			/* Spangap fork: snapshot per-packet signal-quality stats onto the
			 * link's "last received" fields so consumers can read
			 * rssi()/snr()/q() without holding the Packet (backport of
			 * upstream attermann/microReticulum 032c751). NaN means the source
			 * packet (or its receiving interface) didn't carry that metric —
			 * which is the case for every packet today: no interface here
			 * populates them yet (iface-lora → rnsd doesn't forward radio
			 * stats over ITS), so this is dormant until that wiring lands. */
			if (!Type::isNan(packet.rssi())) _object->_rssi = packet.rssi();
			if (!Type::isNan(packet.snr()))  _object->_snr  = packet.snr();
			if (!Type::isNan(packet.q()))    _object->_q    = packet.q();
			if (_object->_status == STALE) {
				_object->_status = Type::Link::ACTIVE;
			}

			if (packet.packet_type() == Type::Packet::DATA) {
				[[maybe_unused]] bool should_query = false;
				switch (packet.context()) {
				case Type::Packet::CONTEXT_NONE:
				{
					const Bytes plaintext = decrypt(packet.data());
					if (plaintext) {
						if (_object->_callbacks._packet) {
							//z thread = threading.Thread(target=_object->_callbacks.packet, args=(plaintext, packet))
							//z thread.daemon = True
							//z thread.start()
							try {
								_object->_callbacks._packet(plaintext, packet);
							}
							catch (const std::exception& e) {
								ERRORF("Error while executing packet callback from %s. The contained exception was: %s", toString().c_str(), e.what());
							}
						}
						else {
							/* Spangap: an inbound DATA packet decrypted on this link but no
							 * packet callback is wired yet. On a recipient (non-initiator) link
							 * this is the half-open fingerprint: we validated the link request
							 * and derived keys (HANDSHAKE) but never processed the initiator's
							 * LRRTT, so the owner establishment callback (which wires the packet
							 * callback) never fired. Over half-duplex LoRa the LRRTT — sent by
							 * the initiator immediately after our LRPROOF — is easily missed
							 * while our radio is still turning around. The initiator already
							 * considers the link ACTIVE and is sending us application data.
							 *
							 * The LRRTT carries only the measured RTT (telemetry), nothing we
							 * must receive to function, so recover by promoting the link
							 * ourselves on this first authentic inbound packet — mirroring what
							 * rtt_packet() would have done, with a locally-estimated RTT — then
							 * deliver the packet instead of dropping it. That the packet
							 * decrypted with the handshake-derived key proves it is genuinely
							 * from our peer, so this cannot be spoofed into activating a link. */
							if (!_object->_initiator && _object->_status != Type::Link::CLOSED
							    && !_object->_callbacks._packet) {
								activate_without_rtt();
							}
							/* If establishment wired a callback (and did not tear us down),
							 * deliver this first packet rather than losing it. */
							if (_object->_status != Type::Link::CLOSED && _object->_callbacks._packet) {
								try {
									_object->_callbacks._packet(plaintext, packet);
								}
								catch (const std::exception& e) {
									ERRORF("Error while executing packet callback from %s. The contained exception was: %s", toString().c_str(), e.what());
								}
							}
							else {
								WARNINGF("Link %s: inbound DATA (%u B) with no packet callback wired "
								         "— dropped (status=%d). Half-open/unestablished link?",
									toString().c_str(), (unsigned)plaintext.size(), (int)_object->_status);
							}
						}
						
						if (_object->_destination.proof_strategy() == Type::Destination::PROVE_ALL) {
							const_cast<Packet&>(packet).prove();
							should_query = true;
						}
						else if (_object->_destination.proof_strategy() == Type::Destination::PROVE_APP) {
							if (_object->_destination.callbacks()._proof_requested) {
								try {
									if (_object->_destination.callbacks()._proof_requested(packet)) {
										const_cast<Packet&>(packet).prove();
										should_query = true;
									}
								}
								catch (const std::exception& e) {
									ERRORF("Error while executing proof request callback from %s. The contained exception was: %s", toString().c_str(), e.what());
								}
							}
						}
					}
					break;
				}
				case Type::Packet::LINKIDENTIFY:
				{
					const Bytes plaintext = decrypt(packet.data());
					if (plaintext) {
						if (!(_object->_initiator) && plaintext.size() == Type::Identity::KEYSIZE/8 + Type::Identity::SIGLENGTH/8) {
							const Bytes public_key   = plaintext.left(Type::Identity::KEYSIZE/8);
							const Bytes signed_data  = _object->_link_id + public_key;
							const Bytes signature    = plaintext.mid(Type::Identity::KEYSIZE/8, Type::Identity::SIGLENGTH/8);
							Identity identity(false);
							identity.load_public_key(public_key);

							if (identity.validate(signature, signed_data)) {
								/* The identify follows the RTT packet at once,
								 * so when that was lost this is the first
								 * packet over the link: activate first, or the
								 * identity lands on a link nobody is listening
								 * to yet. */
								if (_object->_status == Type::Link::HANDSHAKE) {
									activate_without_rtt();
								}
								/* Proved, so the initiator knows the identity
								 * arrived and does not send it again. */
								const_cast<Packet&>(packet).prove();
								_object->__remote_identity = identity;
								if (_object->_callbacks._remote_identified) {
									try {
										_object->_callbacks._remote_identified(*this, _object->__remote_identity);
									}
									catch (const std::exception& e) {
										ERRORF("Error while executing remote identified callback from %s. The contained exception was: %s", toString().c_str(), e.what());
									}
								}
							}
						}
					}
					break;
				}
				case Type::Packet::REQUEST:
				{
					try {
						const Bytes request_id = packet.getTruncatedHash();
						const Bytes packed_request = decrypt(packet.data());
						if (packed_request) {
                            //p unpacked_request = umsgpack.unpackb(packed_request)
							MsgPack::Unpacker unpacker;
							unpacker.feed(packed_request.data(), packed_request.size());
							// CBA TODO OPTIMIZE MSGPACK
							double requested_at;
							MsgPack::bin_t<uint8_t> path_hash;
							MsgPack::bin_t<uint8_t> request_data;
							unpacker.from_request(requested_at, path_hash, request_data);
							ResourceRequest resource_request;
							resource_request._requested_at = requested_at;
							resource_request._path_hash = path_hash;
							resource_request._request_data = request_data;
							handle_request(request_id, resource_request);
						}
					}
					catch (const std::exception& e) {
						ERRORF("Error occurred while handling request. The contained exception was: %s", e.what());
					}
					break;
				}
				case Type::Packet::RESPONSE:
				{
					try {
						const Bytes packed_response = decrypt(packet.data());
						if (packed_response) {
							//p unpacked_response = umsgpack.unpackb(packed_response)
							//p request_id = unpacked_response[0]
							//p response_data = unpacked_response[1]
                            //p transfer_size = len(umsgpack.packb(response_data))-2
							MsgPack::Unpacker unpacker;
							unpacker.feed(packed_response.data(), packed_response.size());
							MsgPack::bin_t<uint8_t> request_id;
							MsgPack::bin_t<uint8_t> response_data;
							unpacker.from_response(request_id, response_data);
							/* Reference RNS reports the payload's packed size;
							 * response_data is already the payload's bytes, and
							 * this only feeds progress reporting. */
							size_t transfer_size = response_data.size();
							handle_response(Bytes(request_id.data(), request_id.size()), Bytes(response_data.data(), response_data.size()), transfer_size, transfer_size);
						}
					}
					catch (const std::exception& e) {
						ERRORF("Error occurred while handling response. The contained exception was: %s", e.what());
					}
					break;
				}
				case Type::Packet::LRRTT:
				{
					/* Only the first RTT packet activates. The initiator sends
					 * another for every repeat of the link proof it hears, and
					 * one of those arriving on an active link is spent. */
					bool activates = !_object->_initiator && _object->_status == Type::Link::HANDSHAKE;
					DEBUGF("Link %s: LRRTT packet received (initiator=%d, status=%d) — %s",
						toString().c_str(), (int)_object->_initiator, (int)_object->_status,
						activates ? "activating recipient link" : "ignored");
					if (activates) {
						rtt_packet(packet);
					}
					break;
				}
				case Type::Packet::LINKCLOSE:
				{
					teardown_packet(packet);
					break;
				}
/*z
				case Type::Packet::RESOURCE_ADV:
				{
					//p packet.plaintext = decrypt(packet.data)
					const Bytes plaintext = decrypt(packet.data());
					if (plaintext) {
						const_cast<Packet&>(packet).plaintext(plaintext);
						if (ResourceAdvertisement::is_request(packet)) {
							Resource::accept(packet, callback=_object->_request_resource_concluded);
						}
						else if (ResourceAdvertisement::is_response(packet)) {
							Bytes request_id = ResourceAdvertisement::read_request_id(packet)
							for (auto& pending_request : _object->_pending_requests) {
								if (pending_request.request_id == request_id) {
									const Bytes response_resource = Resource::accept(packet, callback=_object->_response_resource_concluded, progress_callback=pending_request.response_resource_progress, request_id = request_id);
									if (response_resource) {
										//p if pending_request.response_size == None:
										if (pending_request.response_size == 0) {
											pending_request.response_size = ResourceAdvertisement::read_size(packet);
										}
										//p if pending_request.response_transfer_size == None:
										if (pending_request.response_transfer_size == 0) {
											pending_request.response_transfer_size = 0;
										}
										pending_request.response_transfer_size += ResourceAdvertisement::read_transfer_size(packet);
										//p if pending_request.started_at == None:
										if (pending_request.started_at == 0.0) {
											pending_request.started_at = OS::time();
										}
										pending_request.response_resource_progress(response_resource);
									}
								}
							}
						}
						else if (_object->_resource_strategy == ACCEPT_NONE) {
							//p pass
						}
						else if (_object->_resource_strategy == ACCEPT_APP) {
							if (_object->_callbacks.resource) {
								try {
									resource_advertisement = RNS.ResourceAdvertisement.unpack(packet.plaintext());
									resource_advertisement.link = *this;
									if (_object->_callbacks.resource(resource_advertisement)) {
										Resource::accept(packet, _object->_callbacks.resource_concluded);
									}
								}
								catch (const std::exception& e) {
									ERRORF("Error while executing resource accept callback from %s. The contained exception was: %s", toString().c_str(), e.what());
								}
						elif _object->_resource_strategy == ACCEPT_ALL:
							RNS.Resource.accept(packet, _object->_callbacks.resource_concluded)
					break;
				}
				case Type::Packet::RESOURCE_REQ:
				{
					const Bytes plaintext = decrypt(packet.data());
					if (plaintext) {
						if ord(plaintext[:1]) == RNS.Resource.HASHMAP_IS_EXHAUSTED:
							resource_hash = plaintext[1+RNS.Resource.MAPHASH_LEN:Type::Identity::HASHLENGTH//8+1+RNS.Resource.MAPHASH_LEN]
						else:
							resource_hash = plaintext[1:Type::Identity::HASHLENGTH//8+1]

						for resource in _object->_outgoing_resources:
							if resource.hash == resource_hash:
								// We need to check that this request has not been
								// received before in order to avoid sequencing errors.
								if not packet.packet_hash in resource.req_hashlist:
									resource.req_hashlist.append(packet.packet_hash)
									resource.request(plaintext)
					break;
				}
				case Type::Packet::RESOURCE_HMU:
				{
					const Bytes plaintext = decrypt(packet.data());
					if (plaintext) {
						resource_hash = plaintext[:Type::Identity::HASHLENGTH//8]
						for resource in _object->_incoming_resources:
							if resource_hash == resource.hash:
								resource.hashmap_update_packet(plaintext)
					break;
				}
				case Type::Packet::RESOURCE_ICL:
				{
					const Bytes plaintext = decrypt(packet.data());
					if (plaintext) {
						resource_hash = plaintext[:Type::Identity::HASHLENGTH//8]
						for resource in _object->_incoming_resources:
							if resource_hash == resource.hash:
								resource.cancel()
					break;
				}
*/
				// Phase F: the /*z … */ sketch above is superseded by the
				// real RESOURCE_ADV/REQ/HMU/ICL cases below (engine in
				// Resource.cpp; docs/plans/phase-f-resource-port.md step 2).
				case Type::Packet::RESOURCE_ADV:
				{
					const Bytes plaintext = decrypt(packet.data());
					if (plaintext) {
						const_cast<Packet&>(packet).plaintext(plaintext);
						try {
							if (ResourceAdvertisement::is_request(packet)) {
								// Request carried as a resource (Link::request
								// payload > MDU). Concluded via the RESOURCE
								// part path -> request_resource_concluded().
								Resource::accept(packet);
							}
							else if (ResourceAdvertisement::is_response(packet)) {
								const Bytes request_id = ResourceAdvertisement::read_request_id(packet);
								for (auto& pending_request : _object->_pending_requests) {
									if (pending_request.request_id() == request_id) {
										Resource::accept(packet, nullptr, nullptr, request_id);
										break;
									}
								}
							}
							else if (_object->_resource_strategy == ACCEPT_NONE) {
								// Drop — this link does not accept resources.
							}
							else if (_object->_resource_strategy == ACCEPT_APP) {
								if (_object->_callbacks._resource) {
									ResourceAdvertisement adv = ResourceAdvertisement::unpack(const_cast<Packet&>(packet).plaintext());
									adv.link = this;
									if (_object->_callbacks._resource(adv)) {
										Resource::accept(packet, _object->_callbacks._resource_concluded);
									}
								}
							}
							else if (_object->_resource_strategy == ACCEPT_ALL) {
								Resource::accept(packet, _object->_callbacks._resource_concluded);
							}
						}
						catch (const std::exception& e) {
							ERRORF("Error while accepting resource advertisement on %s: %s", toString().c_str(), e.what());
						}
					}
					break;
				}
				case Type::Packet::RESOURCE_REQ:
				{
					try {
						const Bytes plaintext = decrypt(packet.data());
						if (plaintext && plaintext.size() >= (size_t)(1 + Type::Identity::HASHLENGTH/8)) {
							Bytes resource_hash;
							if ((uint8_t)plaintext.data()[0] == Type::Resource::HASHMAP_IS_EXHAUSTED) {
								resource_hash = plaintext.mid(1 + Type::Resource::MAPHASH_LEN, Type::Identity::HASHLENGTH/8);
							}
							else {
								resource_hash = plaintext.mid(1, Type::Identity::HASHLENGTH/8);
							}
							for (auto& resource : _object->_outgoing_resources) {
								if (resource_hash == resource.hash()) {
									// Spangap fork: dedupe retransmitted requests
									// by outer packet hash (backport of upstream
									// 032c751 req_hashlist) — a repeated REQ, common
									// over half-duplex LoRa, no longer resends the
									// whole part window.
									Resource r = resource;
									if (!r.has_request_hash(packet.packet_hash())) {
										r.note_request_hash(packet.packet_hash());
										r.request(plaintext);
									}
									break;
								}
							}
						}
					}
					catch (const std::exception& e) {
						ERRORF("Link: RESOURCE_REQ handling threw on %s: %s",
						       toString().c_str(), e.what());
					}
					break;
				}
				case Type::Packet::RESOURCE_HMU:
				{
					// Multi-segment hashmap update: resource_hash(32) ||
					// msgpack[segment, hashmap]. Route to the matching
					// incoming resource so it can pull the next segment.
					const Bytes plaintext = decrypt(packet.data());
					if (plaintext && plaintext.size() >= (size_t)(Type::Identity::HASHLENGTH/8)) {
						const Bytes resource_hash = plaintext.left(Type::Identity::HASHLENGTH/8);
						// Spangap fork: iterate a snapshot (backport of upstream
						// 032c751) — hashmap_update_packet can re-request and, on a
						// future change, conclude; a copy keeps us off the live set.
						std::vector<Resource> incoming(_object->_incoming_resources.begin(),
						                               _object->_incoming_resources.end());
						for (auto& resource : incoming) {
							if (resource_hash == resource.hash()) {
								resource.hashmap_update_packet(plaintext);
								break;
							}
						}
					}
					break;
				}
				case Type::Packet::RESOURCE_ICL:
				{
					try {
						const Bytes plaintext = decrypt(packet.data());
						if (plaintext && plaintext.size() >= (size_t)(Type::Identity::HASHLENGTH/8)) {
							const Bytes resource_hash = plaintext.left(Type::Identity::HASHLENGTH/8);
							Resource to_cancel{Type::NONE};
							for (auto& resource : _object->_incoming_resources) {
								if (resource_hash == resource.hash()) {
									to_cancel = resource;
									break;
								}
							}
							if (to_cancel) {
								Resource r = to_cancel;
								r.cancel();
								if (_object->_incoming_resources.count(to_cancel) > 0) {
									_object->_incoming_resources.erase(to_cancel);
								}
							}
						}
					}
					catch (const std::exception& e) {
						ERRORF("Link: RESOURCE_ICL handling threw on %s: %s",
						       toString().c_str(), e.what());
					}
					break;
				}
				case Type::Packet::KEEPALIVE:
				{
					if (!_object->_initiator && packet.data() == "\xFF") {
                        //p keepalive_packet = RNS.Packet(self, bytes([0xFE]), context=RNS.Packet.KEEPALIVE)
						Packet keepalive_packet(*this, Bytes("\xFE"), Type::Packet::DATA, Type::Packet::KEEPALIVE);
						keepalive_packet.send();
						had_outbound(true);
						INFOF("Link %s: keepalive answered", toString().c_str());
					}
					else if (_object->_initiator) {
						INFOF("Link %s: keepalive reply received (0x%02x)", toString().c_str(),
						      packet.data().size() ? (unsigned)packet.data().data()[0] : 0u);
					}
					break;
				}
				// TODO: find the most efficient way to allow multiple
				// transfers at the same time, sending resource hash on
				// each packet is a huge overhead. Probably some kind
				// of hash -> sequence map
				case Type::Packet::RESOURCE:
				{
					try {
						// Spangap fork: snapshot before receive_part (backport of
						// upstream 032c751). receive_part()/assemble() can conclude
						// and fire the consumer's callback, which may erase from
						// _incoming_resources mid-iteration — iterating a copy keeps
						// the referent we read into `completed` alive past any erase.
						Resource completed{Type::NONE};
						std::vector<Resource> incoming(_object->_incoming_resources.begin(),
						                               _object->_incoming_resources.end());
						for (auto& resource : incoming) {
							if (resource.receive_part(packet.data())) {
								const Type::Resource::status st = resource.status();
								if (st == Type::Resource::COMPLETE ||
								    st == Type::Resource::CORRUPT  ||
								    st == Type::Resource::FAILED) {
									if (resource.is_request()) {
										request_resource_concluded(resource);
									}
									else if (resource.is_response()) {
										response_resource_concluded(resource);
									}
									// App resources: the engine already invoked
									// the consumer's resource_concluded callback.
									completed = resource;
								}
								break;   // a part maps to at most one resource
							}
						}
						if (completed && _object->_incoming_resources.count(completed) > 0) {
							_object->_incoming_resources.erase(completed);
						}
					}
					catch (const std::exception& e) {
						ERRORF("Link: RESOURCE part handling threw on %s: %s",
						       toString().c_str(), e.what());
					}
					break;
				}
				case Type::Packet::CHANNEL:
				{
					if (!_object->_channel) {
						DEBUGF("Link %s: channel data received without open channel", toString().c_str());
					}
					else {
						const_cast<Packet&>(packet).prove();
						const Bytes plaintext = decrypt(packet.data());
						if (plaintext) {
							_object->_channel._receive(plaintext);
						}
					}
					break;
				}
				default:
					/* Other resource/proof/control contexts not yet
					 * wired in this fork (Phase A only ports the Link
					 * wire shape; Phase F+ wires the resource paths). */
					break;
				}
			}
			else if (packet.packet_type() == Type::Packet::PROOF) {
				if (packet.context() == Type::Packet::RESOURCE_PRF) {
					try {
						// Spangap fork: snapshot before validate_proof (backport of
						// upstream 032c751). validate_proof() concludes and fires
						// the consumer's callback, which may erase from
						// _outgoing_resources mid-iteration — iterate a copy so the
						// referent we read into `proven` survives the erase.
						Bytes resource_hash = packet.data().left(Type::Identity::HASHLENGTH/8);
						Resource proven{Type::NONE};
						std::vector<Resource> outgoing(_object->_outgoing_resources.begin(),
						                               _object->_outgoing_resources.end());
						for (auto& resource : outgoing) {
							if (resource_hash == resource.hash()) {
								resource.validate_proof(packet.data());
								if (resource.status() == Type::Resource::COMPLETE) {
									proven = resource;
								}
								break;
							}
						}
						if (proven && _object->_outgoing_resources.count(proven) > 0) {
							_object->_outgoing_resources.erase(proven);
						}
					}
					catch (const std::exception& e) {
						ERRORF("Link: RESOURCE_PRF handling threw on %s: %s",
						       toString().c_str(), e.what());
					}
				}
			}
		}
	}

	_object->_watchdog_lock = false;
}

const Bytes Link::encrypt(const Bytes& plaintext) {
	assert(_object);
	TRACE("Link::encrypt: encrypting data...");
	try {
		if (!_object->_token) {
			try {
				_object->_token.reset(new Token(_object->_derived_key));
			}
			catch (const std::exception& e) {
				ERRORF("Could not instantiate Token while performing encryption on link %s. The contained exception was: %s", toString().c_str(), e.what());
				throw e;
			}
		}
		return _object->_token->encrypt(plaintext);
	}
	catch (const std::exception& e) {
		ERRORF("Encryption on link %s failed. The contained exception was: %s", toString().c_str(), e.what());
		throw e;
	}
}

const Bytes Link::decrypt(const Bytes& ciphertext) {
	assert(_object);
	TRACE("Link::decrypt: decrypting data...");
	try {
		if (!_object->_token) {
			_object->_token.reset(new Token(_object->_derived_key));
		}
		return _object->_token->decrypt(ciphertext);
	}
	catch (const std::exception& e) {
		ERRORF("Decryption failed on link %s. The contained exception was: %s", toString().c_str(), e.what());
		return {Bytes::NONE};
	}
}

const Bytes Link::sign(const Bytes& message) {
	assert(_object);
	return _object->_sig_prv->sign(message);
}

bool Link::validate(const Bytes& signature, const Bytes& message) {
	assert(_object);
	try {
		/* verify() reports by return value and never throws — see
		 * Identity::validate for the port bug this shape invited. */
		return _object->_peer_sig_pub->verify(signature, message);
	}
	catch (const std::exception& e) {
		return false;
	}
}

void Link::set_link_established_callback(Callbacks::established callback) {
	assert(_object);
	_object->_callbacks._established = callback;
}

void Link::set_link_closed_callback(Callbacks::closed callback) {
	assert(_object);
	_object->_callbacks._closed = callback;
}

void Link::set_packet_callback(Callbacks::packet callback) {
	assert(_object);
	_object->_callbacks._packet = callback;
}

void Link::set_remote_identified_callback(Callbacks::remote_identified callback) {
	assert(_object);
	_object->_callbacks._remote_identified = callback;
}

void Link::set_resource_callback(Callbacks::resource callback) {
	assert(_object);
	_object->_callbacks._resource = callback;
}

void Link::set_resource_started_callback(Callbacks::resource_started callback) {
	assert(_object);
	_object->_callbacks._resource_started = callback;
}

void Link::set_resource_concluded_callback(Callbacks::resource_concluded callback) {
	assert(_object);
	_object->_callbacks._resource_concluded = callback;
}


void Link::resource_concluded(const Resource& resource) {
	assert(_object);
	if (_object->_incoming_resources.count(resource) > 0) {
		_object->_incoming_resources.erase(resource);
	}
	if (_object->_outgoing_resources.count(resource) > 0) {
		_object->_outgoing_resources.erase(resource);
	}
}

/*
Sets the resource strategy for the link.

:param resource_strategy: One of ``RNS.ACCEPT_NONE``, ``RNS.ACCEPT_ALL`` or ``RNS.ACCEPT_APP``. If ``RNS.ACCEPT_APP`` is set, the `resource_callback` will be called to determine whether the resource should be accepted or not.
:raises: *TypeError* if the resource strategy is unsupported.
*/
void Link::set_resource_strategy(resource_strategy strategy) {
	assert(_object);
	if (!(strategy & resource_strategies)) {
		throw std::runtime_error("Unsupported resource strategy");
	}
	else {
		_object->_resource_strategy = strategy;
	}
}

void Link::register_outgoing_resource(const Resource& resource) {
	assert(_object);
	_object->_outgoing_resources.insert(resource);
}

void Link::register_incoming_resource(const Resource& resource) {
	assert(_object);
	_object->_incoming_resources.insert(resource);
}

bool Link::has_incoming_resource(const Resource& resource) {
	assert(_object);
	for (const auto& incoming_resource : _object->_incoming_resources) {
		if (incoming_resource.hash() == resource.hash()) {
			return true;
		}
	}
	return false;
}

// Drive the poll-driven Resource watchdogs (upstream runs one thread per
// resource; here Transport::jobs calls this per active link). Concluded
// resources are swept out afterwards — completions are already removed by
// the receive paths, so this mainly clears watchdog-cancelled (FAILED)
// transfers. Iterates over copies: watchdog() → cancel() → concluded
// callbacks may re-enter and mutate the underlying sets.
void Link::resource_watchdogs() {
	assert(_object);
	const double now = OS::time();
	std::set<Resource> outgoing(_object->_outgoing_resources);
	for (const auto& resource : outgoing) {
		Resource r = resource;
		r.watchdog(now);
		if (r.status() == Type::Resource::FAILED ||
		    r.status() == Type::Resource::COMPLETE) {
			_object->_outgoing_resources.erase(resource);
		}
	}
	std::set<Resource> incoming(_object->_incoming_resources);
	for (const auto& resource : incoming) {
		Resource r = resource;
		r.watchdog(now);
		if (r.status() == Type::Resource::FAILED ||
		    r.status() == Type::Resource::COMPLETE ||
		    r.status() == Type::Resource::CORRUPT) {
			_object->_incoming_resources.erase(resource);
		}
	}
}

void Link::cancel_outgoing_resource(const Resource& resource) {
	assert(_object);
	if (_object->_outgoing_resources.count(resource) > 0) {
		_object->_outgoing_resources.erase(resource);
	}
	else {
		ERROR("Attempt to cancel a non-existing outgoing resource");
	}
}

void Link::cancel_incoming_resource(const Resource& resource) {
	assert(_object);
	if (_object->_incoming_resources.count(resource)) {
		_object->_incoming_resources.erase(resource);
	}
	else {
		ERROR("Attempt to cancel a non-existing incoming resource");
	}
}

bool Link::ready_for_new_resource() {
	assert(_object);
	return (_object->_outgoing_resources.size() > 0);
}

std::string Link::toString() const {
	if (!_object) {
		return "";
	}
	return "{Link:" + _object->_link_id.toHex() + "}";
}

// getters

double Link::rtt() const {
	assert(_object);
	return _object->_rtt;
}

const Destination& Link::destination() const {
	assert(_object);
	return _object->_destination;
}

const Interface& Link::attached_interface() const {
	assert(_object);
	return _object->_attached_interface;
}

// CBA LINK
/*
const Destination& Link::link_destination() const {
	assert(_object);
	return _object->_link_destination;
}
*/

const Bytes& Link::link_id() const {
	assert(_object);
	return _object->_link_id;
}

const Bytes& Link::hash() const {
	assert(_object);
	return _object->_hash;
}

uint16_t Link::mtu() const {
	assert(_object);
	return _object->_mtu;
}

Type::Link::status Link::status() const {
	assert(_object);
	return _object->_status;
}

uint16_t Link::keepalive() const {
	assert(_object);
	return _object->_keepalive;
}

double Link::establishment_timeout() const {
	assert(_object);
	return _object->_establishment_timeout;
}

uint16_t Link::establishment_cost() const {
	assert(_object);
	return _object->_establishment_cost;
}

uint8_t Link::expected_hops() const {
	assert(_object);
	return _object->_expected_hops;
}

uint8_t Link::traffic_timeout_factor() const {
	assert(_object);
	return _object->_traffic_timeout_factor;
}

double Link::request_time() const {
	assert(_object);
	return _object->_request_time;
}

double Link::last_inbound() const {
	assert(_object);
	return _object->_last_inbound;
}

// Spangap fork: last-received signal-quality readings on this link
// (backport of upstream attermann/microReticulum 032c751). NaN until an
// interface that measures them populates the inbound Packet — see
// Link::receive.
float Link::rssi() const {
	assert(_object);
	return _object->_rssi;
}

float Link::snr() const {
	assert(_object);
	return _object->_snr;
}

float Link::q() const {
	assert(_object);
	return _object->_q;
}

std::set<RNS::RequestReceipt>& Link::pending_requests() const {
	assert(_object);
	return _object->_pending_requests;
}

Type::Link::teardown_reason Link::teardown_reason() const {
	assert(_object);
	return _object->_teardown_reason;
}

bool Link::initiator() const {
	assert(_object);
	return _object->_initiator;
}

// setters

void Link::destination(const Destination& destination) {
	assert(_object);
	_object->_destination = destination;
}

void Link::attached_interface(const Interface& interface) {
	assert(_object);
	_object->_attached_interface = interface;
}

void Link::establishment_timeout(double timeout) {
	assert(_object);
	_object->_establishment_timeout = timeout;
}

void Link::establishment_cost(uint16_t cost) {
	assert(_object);
	_object->_establishment_cost = cost;
}

void Link::request_time(double time) {
	assert(_object);
	_object->_request_time = time;
}

void Link::last_inbound(double time) {
	assert(_object);
	_object->_last_inbound = time;
}

void Link::last_proof(double time) {
	assert(_object);
	_object->_last_proof = time;
}

void Link::last_outbound(double time) {
	assert(_object);
	_object->_last_outbound = time;
}

void Link::increment_tx() {
	assert(_object);
	_object->_tx++;
}

void Link::increment_txbytes(uint16_t bytes) {
	assert(_object);
	_object->_txbytes += bytes;
}

void Link::status(Type::Link::status status) {
	assert(_object);
	_object->_status = status;
}

void Link::mtu(uint16_t mtu) {
	assert(_object);
	_object->_mtu = mtu;
}

void Link::mode(RNS::Type::Link::link_mode mode) {
	assert(_object);
	_object->_mode = mode;
}


//RequestReceipt::RequestReceipt(const Link& link, const PacketReceipt& packet_receipt /*= {Type::NONE}*/, const Resource& resource /*= {Type::NONE}*/, RequestReceipt::Callbacks::response response_callback /*= nullptr*/, RequestReceipt::Callbacks::failed failed_callback /*= nullptr*/, RequestReceipt::Callbacks::progress progress_callback /*= nullptr*/, double timeout /*= 0.0*/, int request_size /*= 0*/) :
RequestReceipt::RequestReceipt(const Link& link, const PacketReceipt& packet_receipt, const Resource& resource, RequestReceipt::Callbacks::response response_callback /*= nullptr*/, RequestReceipt::Callbacks::failed failed_callback /*= nullptr*/, RequestReceipt::Callbacks::progress progress_callback /*= nullptr*/, double timeout /*= 0.0*/, int request_size /*= 0*/) :
	_object(new RequestReceiptData())
{
	assert(_object);
	_object->_packet_receipt = packet_receipt;
	_object->_resource = resource;
	if (_object->_packet_receipt) {
		_object->_hash = packet_receipt.truncated_hash();
		//z _object->_packet_receipt.set_timeout_callback(request_timed_out);
		_object->_started_at = OS::time();
	}
	else if (_object->_resource) {
		_object->_hash = resource.request_id();
		// CBA TODO Need to find cross-platform way of passing class method as callback
		//z const_cast<Resource&>(resource).set_concluded_callback(request_resource_concluded);
		//z const_cast<Resource&>(resource).set_concluded_callback(std::bind(&RequestReceipt::request_resource_concluded, this, std::placeholders::_1));
	}
	_object->_link = link;
	_object->_request_id = _object->_hash;
	_object->_request_size = request_size;
	_object->_sent_at = OS::time();
	if (timeout != 0.0) {
		_object->_timeout = timeout;
	}
	else {
		throw std::invalid_argument("No timeout specified for request receipt");
	}

	_object->_callbacks._response = response_callback;
	_object->_callbacks._failed = failed_callback;
	_object->_callbacks._progress = progress_callback;

	_object->_link.pending_requests().insert(*this);
}

void RequestReceipt::request_resource_concluded(const Resource& resource) {
	assert(_object);
	if (resource.status() == Type::Resource::COMPLETE) {
		DEBUGF("Request %s successfully sent as resource.", _object->_request_id.toHex().c_str());
		if (_object->_started_at == 0.0) {
			_object->_started_at = OS::time();
		}
		_object->_status = Type::RequestReceipt::DELIVERED;
		_object->_resource_response_timeout = OS::time() + _object->_timeout;
		//p response_timeout_thread = threading.Thread(target=_object->___response_timeout_job)
		//p response_timeout_thread.daemon = True
		//p response_timeout_thread.start()
	}
	else {
		DEBUGF("Sending request %s as resource failed with status: %d", _object->_request_id.toHex().c_str(), resource.status());
		_object->_status = Type::RequestReceipt::FAILED;
		_object->_concluded_at = OS::time();
		_object->_link.pending_requests().erase(*this);
		if (_object->_callbacks._failed != nullptr) {
			try {
				_object->_callbacks._failed(*this);
			}
			catch (const std::exception& e) {
				ERRORF("Error while executing request failed callback from %s. The contained exception was: %s", toString().c_str(), e.what());
			}
		}
	}
}


void RequestReceipt::__response_timeout_job() {
	assert(_object);
	while (_object->_status == Type::RequestReceipt::DELIVERED) {
		double now = OS::time();
		if (now > _object->___resource_response_timeout) {
			request_timed_out({Type::NONE});
		}

		OS::sleep(0.1);
	}
}


void RequestReceipt::request_timed_out(const PacketReceipt& packet_receipt) {
	assert(_object);
	_object->_status = Type::RequestReceipt::FAILED;
	_object->_concluded_at = OS::time();
	_object->_link.pending_requests().erase(*this);

	if (_object->_callbacks._failed != nullptr) {
		try {
			_object->_callbacks._failed(*this);
		}
		catch (const std::exception& e) {
			ERRORF("Error while executing request timed out callback from %s. The contained exception was: %s", toString().c_str(), e.what());
		}
	}
}


void RequestReceipt::response_resource_progress(const Resource& resource) {
	assert(_object);
	if (resource) {
		if (_object->_status != Type::RequestReceipt::FAILED) {
			_object->_status = Type::RequestReceipt::RECEIVING;
			if (_object->_packet_receipt) {
				if (_object->_packet_receipt.status() != Type::PacketReceipt::DELIVERED) {
					_object->_packet_receipt.status(Type::PacketReceipt::DELIVERED);
					_object->_packet_receipt.proved(true);
					_object->_packet_receipt.concluded_at(OS::time());
					if (_object->_packet_receipt.callbacks()._delivery != nullptr) {
						_object->_packet_receipt.callbacks()._delivery(_object->_packet_receipt);
					}
				}
			}

			_object->_progress = resource.get_progress();

			if (_object->_callbacks._progress != nullptr) {
				try {
					_object->_callbacks._progress(*this);
				}
				catch (const std::exception& e) {
					ERRORF("Error while executing response progress callback from %s. The contained exception was: %s", toString().c_str(), e.what());
				}
			}
		}
		else {
			const_cast<Resource&>(resource).cancel();
		}
	}
}

void RequestReceipt::response_received(const Bytes& response) {
	assert(_object);
	if (_object->_status != Type::RequestReceipt::FAILED) {
		_object->_progress = 1.0;
		_object->_response = response;
		_object->_status = Type::RequestReceipt::READY;
		_object->_response_concluded_at = OS::time();

		if (_object->_packet_receipt) {
			_object->_packet_receipt.status(Type::PacketReceipt::DELIVERED);
			_object->_packet_receipt.proved(true);
			_object->_packet_receipt.concluded_at(OS::time());
			if (_object->_packet_receipt.callbacks()._delivery != nullptr) {
				_object->_packet_receipt.callbacks()._delivery(_object->_packet_receipt);
			}
		}
		if (_object->_callbacks._progress != nullptr) {
			try {
				_object->_callbacks._progress(*this);
			}
			catch (const std::exception& e) {
				ERRORF("Error while executing response progress callback from %s. The contained exception was: %s", toString().c_str(), e.what());
			}
		}
		if (_object->_callbacks._response != nullptr) {
			try {
				_object->_callbacks._response(*this);
			}
			catch (const std::exception& e) {
				ERRORF("Error while executing response received callback from %s. The contained exception was: %s", toString().c_str(), e.what());
			}
		}
	}
}

// :returns: The request ID as *bytes*.
const Bytes& RequestReceipt::get_request_id() const {
	assert(_object);
	return _object->_request_id;
}

// :returns: The current status of the request, one of ``RNS.RequestReceipt.FAILED``, ``RNS.RequestReceipt.SENT``, ``RNS.RequestReceipt.DELIVERED``, ``RNS.RequestReceipt.READY``.
Type::RequestReceipt::status RequestReceipt::get_status() const {
	assert(_object);
	return _object->_status;
}

// :returns: The progress of a response being received as a *float* between 0.0 and 1.0.
float RequestReceipt::get_progress() const {
	assert(_object);
	return _object->_progress;
}

// :returns: The response as *bytes* if it is ready, otherwise *None*.
const Bytes RequestReceipt::get_response() const {
	assert(_object);
	if (_object->_status == Type::RequestReceipt::READY) {
		return _object->_response;
	}
	else {
		return Bytes::NONE;
	}
}

// :returns: The response time of the request in seconds.
double RequestReceipt::get_response_time() const {
	assert(_object);
	if (_object->_status == Type::RequestReceipt::READY) {
		return _object->_response_concluded_at - _object->_started_at;
	}
	else {
		return 0.0;
	}
}

std::string RequestReceipt::toString() const {
	if (!_object) {
		return "";
	}
	return "{RequestReceipt:" + _object->_hash.toHex() + "}";
}

// getters

const Bytes& RequestReceipt::hash() const {
	assert(_object);
	return _object->_hash;
}

const Bytes& RequestReceipt::request_id() const {
	assert(_object);
	return _object->_request_id;
}

size_t RequestReceipt::response_transfer_size() const {
	assert(_object);
	return _object->_response_transfer_size;
}

// setters

void RequestReceipt::response_size(size_t size) {
	assert(_object);
	_object->_response_size = size;
}

void RequestReceipt::response_transfer_size(size_t size) {
	assert(_object);
	_object->_response_transfer_size = size;
}
