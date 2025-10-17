#include "sr_router.h"

#include <assert.h>
#include <stdio.h>

#include "sr_arpcache.h"
#include "sr_if.h"
#include "sr_protocol.h"
#include "sr_rt.h"
#include "sr_utils.h"

/*Includes for memcpy, malloc etc*/
#include <string.h> 
#include <stdlib.h> 

/*forward declaration of helper methods*/
void arp_reply_handler(struct sr_instance *sr, uint8_t *packet, unsigned int len);
void arp_request_handler(struct sr_instance *sr, uint8_t *packet, unsigned int len);
void send_icmp_echo_response(struct sr_instance *sr, uint8_t *packet, unsigned int len, char *interface);
void send_icmp_error_response(struct sr_instance *sr, uint8_t *packet, unsigned int len, char *interface, uint8_t type, uint8_t code);
struct sr_rt* longest_prefix_match(struct sr_instance *sr, uint32_t ip_dst);
void forwarding_logic(struct sr_instance *sr, uint8_t *packet, unsigned int len, char *interface);
int my_ip(struct sr_instance *sr, uint32_t ip);
void handle_arpreq(struct sr_instance *sr, struct sr_arpreq *request);


/*---------------------------------------------------------------------
 * Method: sr_init(void)
 * Scope:  Global
 *
 * Initialize the routing subsystem
 *
 *---------------------------------------------------------------------*/

void sr_init(struct sr_instance *sr) {
  /* REQUIRES */
  assert(sr);

  /* Initialize cache and cache cleanup thread */
  sr_arpcache_init(&(sr->cache));

  pthread_attr_init(&(sr->attr));
  pthread_attr_setdetachstate(&(sr->attr), PTHREAD_CREATE_JOINABLE);
  pthread_attr_setscope(&(sr->attr), PTHREAD_SCOPE_SYSTEM);
  pthread_attr_setscope(&(sr->attr), PTHREAD_SCOPE_SYSTEM);
  pthread_t thread;

  pthread_create(&thread, &(sr->attr), sr_arpcache_timeout, sr);

  /* Add initialization code here! */

} /* -- sr_init -- */

/*---------------------------------------------------------------------
 * Method: sr_handlepacket(uint8_t* p,char* interface)
 * Scope:  Global
 *
 * This method is called each time the router receives a packet on the
 * interface.  The packet buffer, the packet length and the receiving
 * interface are passed in as parameters. The packet is complete with
 * ethernet headers.
 *
 * Note: Both the packet buffer and the character's memory are handled
 * by sr_vns_comm.c that means do NOT delete either.  Make a copy of the
 * packet instead if you intend to keep it around beyond the scope of
 * the method call.
 *
 *---------------------------------------------------------------------*/

void sr_handlepacket(struct sr_instance *sr, uint8_t *packet /* lent */,
                     unsigned int len, char *interface /* lent */) {
  /* REQUIRES */
  /* final version*/
  assert(sr);
  assert(packet);
  assert(interface);

  printf("*** -> Received packet of length %d \n", len);

  /* fill in code here */

  /* Sanity check the packet first */
  if (len < sizeof(sr_ethernet_hdr_t)) {
    printf("*** Too short for Ethernet header -> Dropped\n");
    return;
  }   

  /* Determine the type of the packet */
  sr_ethernet_hdr_t *eth_hdr = (sr_ethernet_hdr_t *)packet;
  uint16_t type = ntohs(eth_hdr->ether_type);

  /* Ethernet type is IP */
  if (type == ethertype_ip) {

    /* sanity check packet length before processing IP header */
    if (len < sizeof(sr_ethernet_hdr_t) + sizeof(sr_ip_hdr_t)) {
      printf("*** To short for minimal IP header -> Dropped\n");
      return;
    }
    
    sr_ip_hdr_t *ip_hdr =(sr_ip_hdr_t *)(packet + sizeof(sr_ethernet_hdr_t));
    uint16_t ip_hdr_len = ip_hdr->ip_hl * 4;
    if (len < sizeof(sr_ethernet_hdr_t) + ip_hdr_len) {
      printf("*** Too short for full IP header -> Dropped\n");
      return;
    }

    /* Header length check */
    if (ip_hdr->ip_hl < 5) { 
      printf("*** Invalid IP header length -> Dropped\n");
      return;
    }

    /* Version check */
    if (ip_hdr->ip_v != 4) {
      printf("*** Not IPv4 -> Dropped\n");
      return;
    }

    uint16_t total_len = ntohs(ip_hdr->ip_len);
    /* total length cannot be smaller than header length */
    if (total_len < ip_hdr_len) {
      printf("*** total length less than header length -> Dropped\n");
      return;
    } 

    /* the full IP datagram must fit in the frame we receive */
    if (sizeof(sr_ethernet_hdr_t) + total_len > len) {
      printf("*** total IP length is more than frame -> Dropped\n");
      return;
    }

    /* logic for verifying checksum */
    uint16_t checksum = ip_hdr->ip_sum;
    ip_hdr->ip_sum = 0;
    uint16_t actual_checksum = cksum((uint8_t *)ip_hdr, ip_hdr_len);
    if (checksum != actual_checksum) {
      printf("*** Checksum doesnt match\n");
      return;
    }
    ip_hdr->ip_sum = checksum;    

    /* checksum and checks all passed so check destination IP */
    uint32_t destination = ip_hdr->ip_dst;
    
    if (my_ip(sr, destination)) {
      /* packet is destined for the router itself */
      if (ip_hdr->ip_p == ip_protocol_icmp) {
        /* sanity check length before processing ICMP header */
        if (len < sizeof(sr_ethernet_hdr_t) + ip_hdr_len + sizeof(sr_icmp_hdr_t)) {
          printf("*** Too short for minimal ICMP header -> Dropped\n");
          return;
        }

        /* get pointer to ICMP header and get icmp type and code */
        sr_icmp_hdr_t *icmp_hdr = (sr_icmp_hdr_t *)(packet + sizeof(sr_ethernet_hdr_t) + ip_hdr_len);
        uint8_t icmp_type = icmp_hdr->icmp_type;
        uint8_t icmp_code = icmp_hdr->icmp_code;

        /* verify checksum for ICMP */
        uint16_t icmp_len = total_len - ip_hdr_len;
        if (icmp_len < sizeof(sr_icmp_hdr_t)) {
          printf("*** ICMP length <  header length -> Dropped\n");
          return; 
        }
        uint16_t icmp_checksum = icmp_hdr->icmp_sum;
        icmp_hdr->icmp_sum = 0;
        uint16_t actual_checksum = cksum((uint8_t *)icmp_hdr, icmp_len);
        if (icmp_checksum != actual_checksum) {
          printf("*** ICMP checksum doesnt match -> Dropped\n");
          return;
        }
        icmp_hdr->icmp_sum = icmp_checksum;
        /* verify it is echo request */
        if (icmp_type == 8 && icmp_code == 0) {
          /* send echo response */
          struct sr_if* real_interface = sr_get_interface(sr, interface);
          if (!real_interface) {
            printf("*** No interface found -> Dropped\n");
            return;
          }
          send_icmp_echo_response(sr, packet, len, real_interface->name);
        } else {
          printf("*** not a echo request -> Dropped\n");
          return;
        }

      } else if (ip_hdr->ip_p == 6 || ip_hdr->ip_p == 17) {
        /* send ICMP port unreachable */
        struct sr_if* real_interface = sr_get_interface(sr, interface);
        if (!real_interface) {
          printf("*** No interface found -> Dropped\n");
          return;
        }
        send_icmp_error_response(sr, packet, len, real_interface->name, 3, 3);

      } else {
        /* not ICMP, TCP or UDP, therefore not handled */
        printf("*** Not ICMP, TCP or UDP -> Dropped\n");
        return;
      }

    } else {
      /* packet is not destined for the router, forward it */
      struct sr_if* real_interface = sr_get_interface(sr, interface);
      if (!real_interface) {
        printf("*** No interface found -> Dropped\n");
        return;
      }
      forwarding_logic(sr, packet, len, real_interface->name);
    }

  /* Ethernet type is ARP */
  } else if (type == ethertype_arp) {
    /* sanity check length before processing ARP request/reply */
    if (len < sizeof(sr_ethernet_hdr_t) + sizeof(sr_arp_hdr_t)) {
      printf("*** Too short for  header -> Dropped\n");
      return;
    }
    sr_arp_hdr_t *arp_hdr = (sr_arp_hdr_t *)(packet + sizeof(sr_ethernet_hdr_t));

    /* other sanity checks for ARP header attributes */
    if (ntohs(arp_hdr->ar_hrd) != arp_hrd_ethernet) {
      printf("*** format of hardware address is not ethernet -> Dropped\n");
      return;
    }
    if (ntohs(arp_hdr->ar_pro) != ethertype_ip) {
      printf("*** format of protocol address is not IP -> Dropped\n");
      return;
    }

    if (arp_hdr->ar_pln != 4) {
      printf("*** incorrect protocol address length -> Dropped\n");
      return;
    }

    /* check if ARP request or reply and use corresponding handler */
    if (ntohs(arp_hdr->ar_op) == arp_op_request) {
      arp_request_handler(sr, packet, len);
    } else if (ntohs(arp_hdr->ar_op) == arp_op_reply) {
      arp_reply_handler(sr, packet, len);
    } else {  
      printf("*** Not ARP request or reply -> Dropped\n");
      return;
    }

  /* unsupported ethertype */
  } else {
    printf("*** not supported ethernet type -> Dropped\n");
    return;
  }

} /* end sr_ForwardPacket */

/*---------------------------------------------------------------------
 * Helper: Handle ARP reply
 *---------------------------------------------------------------------*/
void arp_reply_handler(struct sr_instance *sr, uint8_t *packet, unsigned int len){

  sr_arp_hdr_t *arp_hdr = (sr_arp_hdr_t *)(packet + sizeof(sr_ethernet_hdr_t));

  /* sanity check length before processing ARP reply */
  if (len < sizeof(sr_ethernet_hdr_t) + sizeof(sr_arp_hdr_t)) {
    printf("*** Too short for ARP header -> Dropped\n");
    return;
  }

  /* check if is to our IP and drop it if it is not */
  int to_me = 0;
  uint32_t target_ip = arp_hdr->ar_tip;
  struct sr_if* i;
  for (i = sr->if_list; i; i = i->next) {
    if (i->ip == target_ip) {
      to_me = 1;
      break;
    }
  }
  if (!to_me) {
    printf("*** ARP reply not to us -> Dropped\n");
    return;
  }

  /* insert the mapping into the ARP cache and if there is a pending request, update mappings (IP-> MAC) and send all packets */
  struct sr_arpreq *pending_request = sr_arpcache_insert(&sr->cache, arp_hdr->ar_sha, arp_hdr->ar_sip);
  if (pending_request) {
    /* there was a pending request, therefore there are packets to be sent */
    struct sr_packet* queued_packets;
    for (queued_packets = pending_request->packets; queued_packets != NULL; queued_packets = queued_packets->next) {
      sr_ethernet_hdr_t *eth_hdr = (sr_ethernet_hdr_t *)queued_packets->buf;
      struct sr_if* interface = sr_get_interface(sr, queued_packets->iface);
      if (!interface) {
        printf("*** No interface found %s\n", queued_packets->iface);
        continue;
      } else {
        /* found interface so we can set the source MAC address */
        memcpy(eth_hdr->ether_shost, interface->addr, ETHER_ADDR_LEN);
      }
      /* set the destination MAC address from the ARP reply */
      memcpy(eth_hdr->ether_dhost, arp_hdr->ar_sha, ETHER_ADDR_LEN);
      sr_send_packet(sr, queued_packets->buf, queued_packets->len, queued_packets->iface);
    }
    sr_arpreq_destroy(&sr->cache, pending_request);
  } else {
    /* sr_arpcache_insert did not return an entry, therefore no pending ARP requests, just return directly */
    return;
  }
}

/*---------------------------------------------------------------------
 * Helper: Handle ARP request
 *---------------------------------------------------------------------*/
void arp_request_handler(struct sr_instance *sr, uint8_t *packet, unsigned int len){
  
  sr_arp_hdr_t *arp_hdr = (sr_arp_hdr_t *)(packet + sizeof(sr_ethernet_hdr_t));

  /* sanity check length before processing ARP request */
  if (len < sizeof(sr_ethernet_hdr_t) + sizeof(sr_arp_hdr_t)) {
    printf("*** Too short for ARP header -> Dropped\n");
    return;
  }

  /* check if is to our IP and drop it if it is not */
  int to_me = 0;
  struct sr_if* temp;
  uint32_t target_ip = arp_hdr->ar_tip;
  struct sr_if* i;
  for (i = sr->if_list; i; i = i->next) {
    if (i->ip == target_ip) {
      to_me = 1;
      temp = i;
      break;
    }
  }
  if (!to_me) {
    printf("*** ARP request not for us -> Dropped\n");
    return;
  }

  /* insert the mapping into the ARP cache and if there is a pending request, update mappings (IP-> MAC) and send all packets */
  struct sr_arpreq *pending_request = sr_arpcache_insert(&sr->cache, arp_hdr->ar_sha, arp_hdr->ar_sip);
  if (pending_request) {
    /* there was a pending request, therefore there are packets to be sent */
    struct sr_packet* queued_packets;
    for (queued_packets = pending_request->packets; queued_packets != NULL; queued_packets = queued_packets->next) {
      sr_ethernet_hdr_t *eth_hdr = (sr_ethernet_hdr_t *)queued_packets->buf;
      struct sr_if* interface = sr_get_interface(sr, queued_packets->iface);
      if (interface) {
        /* Found interface so we can set the source MAC address */
        memcpy(eth_hdr->ether_shost, interface->addr, ETHER_ADDR_LEN);
      }
      /* set the destination MAC address from the ARP reply */
      memcpy(eth_hdr->ether_dhost, arp_hdr->ar_sha, ETHER_ADDR_LEN);
      sr_send_packet(sr, queued_packets->buf, queued_packets->len, queued_packets->iface);
    }
    sr_arpreq_destroy(&sr->cache, pending_request);
  }

  /* build ARP reply */
  unsigned int arp_reply_len = sizeof(sr_ethernet_hdr_t) + sizeof(sr_arp_hdr_t);
  uint8_t *arp_reply = (uint8_t *)malloc(arp_reply_len);
  if (!arp_reply) {   
    printf("*** Failed to allocate memory for reply -> Dropped\n");
    return;
  }
  sr_ethernet_hdr_t *eth_hdr_reply = (sr_ethernet_hdr_t *)arp_reply;
  sr_arp_hdr_t *arp_hdr_reply = (sr_arp_hdr_t *)(arp_reply + sizeof(sr_ethernet_hdr_t));  

  /* populate ethernet header */
  memcpy(eth_hdr_reply->ether_dhost, arp_hdr->ar_sha, ETHER_ADDR_LEN);
  memcpy(eth_hdr_reply->ether_shost, temp->addr, ETHER_ADDR_LEN);
  eth_hdr_reply->ether_type = htons(ethertype_arp);

  /* populate arp header */
  arp_hdr_reply->ar_hrd = htons(arp_hrd_ethernet);
  arp_hdr_reply->ar_pro = htons(ethertype_ip);
  arp_hdr_reply->ar_hln = ETHER_ADDR_LEN;
  arp_hdr_reply->ar_pln = arp_hdr->ar_pln;
  arp_hdr_reply->ar_op = htons(arp_op_reply);

  memcpy(arp_hdr_reply->ar_sha, temp->addr, ETHER_ADDR_LEN);
  arp_hdr_reply->ar_sip = temp->ip;
  memcpy(arp_hdr_reply->ar_tha, arp_hdr->ar_sha, ETHER_ADDR_LEN);
  arp_hdr_reply->ar_tip = arp_hdr->ar_sip;  

  /* send the packet */
  sr_send_packet(sr, arp_reply, arp_reply_len, temp->name);
  free(arp_reply);
  return;
}

/*---------------------------------------------------------------------
 * Helper: Send ICMP echo response
 *---------------------------------------------------------------------*/
void send_icmp_echo_response(struct sr_instance *sr, uint8_t *packet, unsigned int len, char *interface) {
  /* sanity check's again for safety */
  sr_ethernet_hdr_t *eth_hdr = (sr_ethernet_hdr_t *)packet;
  sr_ip_hdr_t *ip_hdr =(sr_ip_hdr_t *)(packet + sizeof(sr_ethernet_hdr_t));
  uint16_t ip_hdr_len = ip_hdr->ip_hl * 4;
  uint16_t total_len = ntohs(ip_hdr->ip_len);
  if (len < sizeof(sr_ethernet_hdr_t) + ip_hdr_len) {
    printf("*** Too short for full IP header -> Dropped\n");
    return;
  }
  if (len < sizeof(sr_ethernet_hdr_t) + ip_hdr_len + sizeof(sr_icmp_hdr_t)) {
    printf("*** Too short for minimal ICMP header -> Dropped\n");
    return;
  }
  if (len < sizeof(sr_ethernet_hdr_t) + total_len) {
    printf("*** IP length's total is greater than frame -> Dropped\n");
    return;
  }
  if(ip_hdr->ip_v != 4) {
    printf("*** no IPv4 -> Dropped\n");
    return;
  }
  if(ip_hdr->ip_hl < 5) {
    printf("*** not valid IP header length -> Dropped\n");
    return;
  }
  if (ip_hdr->ip_p != ip_protocol_icmp) {
    printf("*** not ICMP protocol -> Dropped\n");
    return;
  }

  /* get pointer to icmp segment and find icmp length */
  sr_icmp_hdr_t *icmp_seg = (sr_icmp_hdr_t *)((uint8_t *)ip_hdr + ip_hdr_len);
  uint16_t icmp_len = total_len - ip_hdr_len;
  if (icmp_len < sizeof(sr_icmp_hdr_t)) {
    printf("*** ICMP length <  header length -> Dropped\n");
    return; 
  }
  /* create reply */
  uint16_t output_len = ip_hdr_len + icmp_len;
  uint16_t total_output_len = sizeof(sr_ethernet_hdr_t) + output_len;
  uint8_t *reply = (uint8_t *)malloc(total_output_len);
  if (!reply) {
    printf("*** Failed to allocate memory for ICMP echo reply -> Dropped\n");
    return;
  }
  /* get pointers to eth header in reply and populate */
  sr_ethernet_hdr_t *reply_eth = (sr_ethernet_hdr_t *)reply;
  struct sr_if* interface_out = sr_get_interface(sr, interface);
  if (!interface_out) {
    printf("*** No interface found %s\n", interface);
    free(reply);
    return;
  }
  memcpy(reply_eth->ether_shost, interface_out->addr, ETHER_ADDR_LEN);
  memcpy(reply_eth->ether_dhost, eth_hdr->ether_shost, ETHER_ADDR_LEN);
  reply_eth->ether_type = htons(ethertype_ip);

  /* get remaining pointers to ip header and icmp header in reply */
  sr_ip_hdr_t *reply_ip = (sr_ip_hdr_t *)(reply + sizeof(sr_ethernet_hdr_t));
  sr_icmp_hdr_t *reply_icmp = (sr_icmp_hdr_t *)(reply + sizeof(sr_ethernet_hdr_t) + ip_hdr_len);

  /* populate ip header in reply */
  memset(reply_ip, 0, ip_hdr_len);
  reply_ip->ip_hl = (uint8_t)(ip_hdr_len / 4);
  reply_ip->ip_v = 4;
  reply_ip->ip_tos = ip_hdr->ip_tos;
  reply_ip->ip_len = htons(output_len);
  reply_ip->ip_id = 0;
  reply_ip->ip_off = 0;
  reply_ip->ip_ttl = 64;
  reply_ip->ip_p = ip_protocol_icmp;
  reply_ip->ip_src = interface_out->ip;
  reply_ip->ip_dst = ip_hdr->ip_src;
  reply_ip->ip_sum = 0;
  reply_ip->ip_sum = cksum((uint8_t *)reply_ip, ip_hdr_len);

  /* populate icmp header in reply */
  memset(reply_icmp, 0, icmp_len);
  /* original icmp segment preserved except type, code and checksum */
  memcpy(reply_icmp, icmp_seg, icmp_len);
  reply_icmp->icmp_type = 0;
  reply_icmp->icmp_code = 0;
  reply_icmp->icmp_sum = 0;
  reply_icmp->icmp_sum = cksum((uint8_t *)reply_icmp, icmp_len);

  /* send the packet */
  sr_send_packet(sr, reply, total_output_len, interface);
  free(reply);
}


/*---------------------------------------------------------------------
 * Helper: Send ICMP error response
 *---------------------------------------------------------------------*/
void send_icmp_error_response(struct sr_instance *sr, uint8_t *packet, unsigned int len, char *interface, uint8_t icmp_type, uint8_t icmp_code) {
  /* sanity check the packet length */
  sr_ethernet_hdr_t *eth_hdr = (sr_ethernet_hdr_t *)packet;
  sr_ip_hdr_t *ip_hdr =(sr_ip_hdr_t *)(packet + sizeof(sr_ethernet_hdr_t));
  uint16_t ip_hdr_len = ip_hdr->ip_hl * 4;
  if (len < sizeof(sr_ethernet_hdr_t) + ip_hdr_len) {
    printf("*** Too short for full IP header -> Dropped\n");
    return;
  }

  /* create space for new packet */
  unsigned int icmp_total_len = sizeof(sr_ethernet_hdr_t) + sizeof(sr_ip_hdr_t) + sizeof(sr_icmp_t3_hdr_t);
  uint8_t *icmp_packet = (uint8_t *)malloc(icmp_total_len);
  if (!icmp_packet) {
    printf("*** Failed to allocate memory for ICMP packet\n");
    return;
  }
  sr_ethernet_hdr_t* eth_out = (sr_ethernet_hdr_t*)icmp_packet;
  sr_ip_hdr_t*       ip_out  = (sr_ip_hdr_t*)(icmp_packet + sizeof(sr_ethernet_hdr_t));
  sr_icmp_t3_hdr_t*  icmp_out= (sr_icmp_t3_hdr_t*)((uint8_t*)ip_out + sizeof(sr_ip_hdr_t));

  struct sr_if* if_out = sr_get_interface(sr, interface);
  if (!if_out) {
    printf("*** No interface %s\n", interface);
    free(icmp_packet);
    return;
  }

  memcpy(eth_out->ether_shost, if_out->addr, ETHER_ADDR_LEN);
  memcpy(eth_out->ether_dhost, eth_hdr->ether_shost, ETHER_ADDR_LEN);
  eth_out->ether_type = htons(ethertype_ip);

  /* populate ip out header */
  memset(ip_out, 0, sizeof(*ip_out));
  ip_out->ip_hl = 5;
  ip_out->ip_v = 4;
  ip_out->ip_tos = 0;
  ip_out->ip_len = htons(sizeof(sr_ip_hdr_t) + sizeof(sr_icmp_t3_hdr_t));
  ip_out->ip_id = 0;
  ip_out->ip_off = 0;
  ip_out->ip_ttl = 64;
  ip_out->ip_p = ip_protocol_icmp;
  ip_out->ip_src = if_out->ip;
  ip_out->ip_dst = ip_hdr->ip_src;
  ip_out->ip_sum = 0;
  ip_out->ip_sum = cksum((uint8_t *)ip_out, sizeof(sr_ip_hdr_t));

  /* populate icmp out */
  memset(icmp_out, 0, sizeof(*icmp_out));

  /* Copy original IP header + first 8 bytes of payload into data[] */
  size_t length_to_copy = (size_t)ip_hdr_len + 8;
  size_t available_space;

  if (len > sizeof(sr_ethernet_hdr_t)) {
    available_space = len - sizeof(sr_ethernet_hdr_t);
  } else {
    available_space = 0;
  }

  if (length_to_copy > ICMP_DATA_SIZE) {
    length_to_copy = ICMP_DATA_SIZE;
  }

  if (length_to_copy > available_space) {
    length_to_copy = available_space;
  }

  memset(icmp_out->data, 0, ICMP_DATA_SIZE);
  memcpy(icmp_out->data, ip_hdr, length_to_copy);

  icmp_out->icmp_type = icmp_type;
  icmp_out->icmp_code = icmp_code;
  icmp_out->icmp_sum = 0;
  icmp_out->icmp_sum = cksum((uint8_t *)icmp_out, sizeof(sr_icmp_t3_hdr_t));

  /* send the packet */
  sr_send_packet(sr, icmp_packet, icmp_total_len, interface);
  free(icmp_packet);
}


/*---------------------------------------------------------------------
 * Helper: Checks if the given IP address matches any of the router's interfaces
 *---------------------------------------------------------------------*/
int my_ip(struct sr_instance *sr, uint32_t ip_nbo) {
  struct sr_if *it;
  for (it = sr->if_list; it != NULL; it = it->next) {
    if (it->ip == ip_nbo){
      return 1;
    }
  }
  return 0;
}

  /*---------------------------------------------------------------------
 * Helper: Calculates the longest prefix match for a given dest IP address
 * returns a pointer to the best matching routing table entry (or NULL)
 *---------------------------------------------------------------------*/
struct sr_rt* longest_prefix_match(struct sr_instance *sr, uint32_t ip_dst_nbo){
  struct sr_rt *best = NULL;
  int best_prefix_len = -1;

  struct sr_rt *r_table;
  for (r_table = sr->routing_table; r_table; r_table = r_table->next) {
    uint32_t mask = r_table->mask.s_addr;
    uint32_t dst_masked = ip_dst_nbo & mask;
    uint32_t rtable_masked = r_table->dest.s_addr & mask;

    if (dst_masked == rtable_masked) {
      /* calculate prefix length of mask */
      uint32_t m = ntohl(mask);
      int count = 0;
      while (m & 0x80000000u) { 
        count++;
        m <<= 1;
      }
      if (count > best_prefix_len) {
        best = r_table;
        best_prefix_len = count;
        if (best_prefix_len == 32){
          break;
        }
      }
    }
  }
  return best;
}

/*---------------------------------------------------------------------
 * Helper: Implement the forwarding logic for IP packets that are not destined to our router
 *---------------------------------------------------------------------*/
void forwarding_logic(struct sr_instance *sr, uint8_t *packet, unsigned int len, char *interface){

  sr_ethernet_hdr_t *eth_hdr = (sr_ethernet_hdr_t *)packet;
  sr_ip_hdr_t *ip_hdr =(sr_ip_hdr_t *)(packet + sizeof(sr_ethernet_hdr_t));

  unsigned int real_len = sizeof(sr_ethernet_hdr_t) + ntohs(ip_hdr->ip_len);
  if (real_len > len) {
    printf("*** length comparison error\n");
    return;
  }

  if (ip_hdr->ip_ttl <= 1) {
    send_icmp_error_response(sr, packet, real_len, interface, 11, 0);
    return;
  }

  /* decrement TTL */
  ip_hdr->ip_ttl -= 1;

  /* recopute checksum right after */
  ip_hdr->ip_sum = 0;
  uint16_t new_sum = cksum((uint8_t *)ip_hdr, ip_hdr->ip_hl * 4);
  ip_hdr->ip_sum = new_sum;

  /* find the longest prefix matching routing table entry */
  struct sr_rt *best = longest_prefix_match(sr, ip_hdr->ip_dst);
  if (best == NULL) {
    send_icmp_error_response(sr, packet, real_len, interface, 3, 0);
    return;
  }

  /* find the next hop IP address */
  uint32_t ip_next_hop;
  if(best->gw.s_addr != 0) {
    ip_next_hop = best->gw.s_addr;
  } else {
    ip_next_hop = ip_hdr->ip_dst;
  }

  struct sr_if *outgoing_if = sr_get_interface(sr, best->interface);
  if (outgoing_if == NULL) {
    printf("*** no outgoing interface found during forwarding\n");
      return;
  }
  memcpy(eth_hdr->ether_shost, outgoing_if->addr, ETHER_ADDR_LEN);

  /* look up next hop IP address in ARP cache */
  struct sr_arpentry *arp_entry = sr_arpcache_lookup(&sr->cache, ip_next_hop);
  if (arp_entry == NULL) {
    /* no entry found in cache add the packet to queue */
    uint8_t *copy = (uint8_t *)malloc(real_len);
    if (!copy){
      printf("*** Failed to make copy in forwarding logic\n");
      return;
    } 
    memcpy(copy, packet, real_len);
    struct sr_arpreq *arpreq = sr_arpcache_queuereq(&sr->cache, ip_next_hop, copy, real_len, outgoing_if->name);
    free(copy);
    handle_arpreq(sr, arpreq);
  } else {
    /* ARP cache hit, send the packet */
    memcpy(eth_hdr->ether_dhost, arp_entry->mac, ETHER_ADDR_LEN);
    sr_send_packet(sr, packet, real_len, outgoing_if->name);
    free(arp_entry);
  }
}
