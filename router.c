#include "protocols.h"
#include "queue.h"
#include "lib.h"
#include <string.h>
#include <arpa/inet.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>

struct route_table_entry *route_table;
int route_table_len;

struct arp_table_entry arp_table[100];
int arp_table_len = 0;

queue pending_packets;

void update_arp_entry(uint32_t ip, uint8_t *mac) {
    for (int i = 0; i < arp_table_len; i++) {
        if (arp_table[i].ip == ip) {
            memcpy(arp_table[i].mac, mac, 6);
            return;
        }
    }
    
    if (arp_table_len < 100) {
        arp_table[arp_table_len].ip = ip;
        memcpy(arp_table[arp_table_len].mac, mac, 6);
        arp_table_len++;
    } else {
        arp_table[0].ip = ip;
        memcpy(arp_table[0].mac, mac, 6);
    }
}

struct arp_table_entry *get_arp_entry(uint32_t ip) {
    for (int i = 0; i < arp_table_len; i++) {
        if (arp_table[i].ip == ip) {
            return &arp_table[i];
        }
    }
    return NULL;
}

int compare(const void *a, const void *b) {
    const struct route_table_entry *route_a = a;
    const struct route_table_entry *route_b = b;
    
    uint32_t net_a = route_a->prefix & route_a->mask;
    uint32_t net_b = route_b->prefix & route_b->mask;
    
    if (net_a < net_b) return -1;
    if (net_a > net_b) return 1;
    if (route_a->mask > route_b->mask) return -1;
    if (route_a->mask < route_b->mask) return 1;
    
    return 0;
}

struct route_table_entry *get_best_route(uint32_t destination_ip) {
    qsort(route_table, route_table_len, sizeof(struct route_table_entry), compare);

    int l = 0, r = route_table_len - 1;
    struct route_table_entry *route = NULL;
    uint32_t mask = 0;

    while (l <= r) {
        int mid = l + (r - l) / 2;
        uint32_t mask_dest = destination_ip & route_table[mid].mask;
        uint32_t mask_prefix = route_table[mid].prefix & route_table[mid].mask;

        if (mask_dest == mask_prefix) {
            if (route_table[mid].mask > mask) {
                route = &route_table[mid];
                mask = route_table[mid].mask;
            }
            r = mid - 1;
        }
        else if (mask_dest < mask_prefix) {
            r = mid - 1;
        }
        else {
            l = mid + 1;
        }
    }
    if (route != NULL) {
        l = 0;
        r = route_table_len - 1;
        
        while (l <= r) {
            int mid = l + (r - l) / 2;
            uint32_t mask_dest = destination_ip & route_table[mid].mask;
            uint32_t mask_prefix = route_table[mid].prefix & route_table[mid].mask;

            if (mask_dest == mask_prefix) {
                if (route_table[mid].mask > mask) {
                    route = &route_table[mid];
                    mask = route_table[mid].mask;
                }
                l = mid + 1;
            }
            else if (mask_dest < mask_prefix) {
                r = mid - 1;
            }
            else {
                l = mid + 1;
            }
        }
    }

    return route;
}

void send_arp_request(uint32_t target_ip, int interface) {
    char buf[MAX_PACKET_LEN];
    struct ether_hdr *eth_hdr = (struct ether_hdr *)buf;
    struct arp_hdr *arp_hdr = (struct arp_hdr *)(buf + sizeof(struct ether_hdr));

    uint8_t broadcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    memcpy(eth_hdr->ethr_dhost, broadcast, 6);
    get_interface_mac(interface, eth_hdr->ethr_shost);
    eth_hdr->ethr_type = htons(0x0806);

    arp_hdr->hw_type = htons(1);
    arp_hdr->proto_type = htons(0x0800);
    arp_hdr->hw_len = 6;
    arp_hdr->proto_len = 4;
    arp_hdr->opcode = htons(1);
    get_interface_mac(interface, arp_hdr->shwa);
    arp_hdr->sprotoa = inet_addr(get_interface_ip(interface));
    memset(arp_hdr->thwa, 0, 6);
    arp_hdr->tprotoa = target_ip;

    send_to_link(sizeof(struct ether_hdr) + sizeof(struct arp_hdr), buf, interface);
}

void send_icmp_error(char *packet, size_t len, uint8_t type, uint8_t code, uint32_t destination_ip) {
    struct ip_hdr *ip = (struct ip_hdr *)(packet + sizeof(struct ether_hdr));
    
    struct route_table_entry *route = get_best_route(destination_ip);
    if (!route) {
        return;
    }

    char new_buf[MAX_PACKET_LEN];
    struct ether_hdr *new_eth = (struct ether_hdr *)new_buf;
    struct ip_hdr *new_ip = (struct ip_hdr *)(new_buf + sizeof(struct ether_hdr));
    struct icmp_hdr *new_icmp = (struct icmp_hdr *)(new_buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));
    uint8_t *icmp_data = (uint8_t *)(new_icmp + 1);

    uint32_t lookup_ip;
    if (route->next_hop == 0) {
        lookup_ip = destination_ip;
    } else {
        lookup_ip = route->next_hop;
    }
    struct arp_table_entry *arp_entry = get_arp_entry(lookup_ip);
    
    if (!arp_entry) {
        char *packet_copy = malloc(len);
        memcpy(packet_copy, packet, len);
        queue_enq(pending_packets, packet_copy);
        send_arp_request(lookup_ip, route->interface);
        return;
    }

    memcpy(new_eth->ethr_dhost, arp_entry->mac, 6);
    get_interface_mac(route->interface, new_eth->ethr_shost);
    new_eth->ethr_type = htons(0x0800);

    new_ip->ver = 4;
    new_ip->ihl = 5;
    new_ip->tos = 0;
    new_ip->tot_len = htons(sizeof(struct ip_hdr) + sizeof(struct icmp_hdr) + 8 + sizeof(struct ip_hdr));
    new_ip->id = 4;
    new_ip->frag = 0;
    new_ip->ttl = 64;
    new_ip->proto = IPPROTO_ICMP;
    new_ip->source_addr = inet_addr(get_interface_ip(route->interface));
    new_ip->dest_addr = destination_ip;
    new_ip->checksum = 0;
    new_ip->checksum = htons(checksum((uint16_t *)new_ip, sizeof(struct ip_hdr)));

    new_icmp->mtype = type;
    new_icmp->mcode = code;
    new_icmp->check = 0;
    new_icmp->un_t.echo_t.id = 0;
    new_icmp->un_t.echo_t.seq = 0;

    memcpy(icmp_data, ip, sizeof(struct ip_hdr) + 8);

    size_t icmp_size = sizeof(struct icmp_hdr) + sizeof(struct ip_hdr) + 8;
    new_icmp->check = htons(checksum((uint16_t *)new_icmp, icmp_size));
    size_t total_size = sizeof(struct ether_hdr) + ntohs(new_ip->tot_len);
    send_to_link(total_size, new_buf, route->interface);
}

int main(int argc, char *argv[]) {
    char buf[MAX_PACKET_LEN];

    route_table = malloc(sizeof(struct route_table_entry) * 80000);
    route_table_len = read_rtable(argv[1], route_table);

    pending_packets = create_queue();

    init(argv + 2, argc - 2);

    while (1) {
        size_t interface;
        size_t len;

        interface = recv_from_any_link(buf, &len);

        struct ether_hdr *eth_hdr = (struct ether_hdr *)buf;
        uint16_t eth_type = ntohs(eth_hdr->ethr_type);

        if (eth_type == 0x0806) {
            struct arp_hdr *arp_hdr = (struct arp_hdr *)(buf + sizeof(struct ether_hdr));
            uint16_t opcode = ntohs(arp_hdr->opcode);
            
            if (opcode == 1) {
                char *router_ip = get_interface_ip(interface);
                if (arp_hdr->tprotoa == inet_addr(router_ip)) {
                    uint8_t my_mac[6];
                    get_interface_mac(interface, my_mac);
                    
                    memcpy(arp_hdr->thwa, arp_hdr->shwa, 6);
                    arp_hdr->tprotoa = arp_hdr->sprotoa;
                    memcpy(arp_hdr->shwa, my_mac, 6);
                    arp_hdr->sprotoa = inet_addr(router_ip);
                    arp_hdr->opcode = htons(2);
                    
                    memcpy(eth_hdr->ethr_dhost, eth_hdr->ethr_shost, 6);
                    memcpy(eth_hdr->ethr_shost, my_mac, 6);
                    
                    send_to_link(len, buf, interface);
                }
            } 
            else if (opcode == 2) {
                update_arp_entry(arp_hdr->sprotoa, arp_hdr->shwa);
                
                while (!queue_empty(pending_packets)) {
                    char *packet = queue_deq(pending_packets);
                    struct ip_hdr *pending_ip = (struct ip_hdr *)(packet + sizeof(struct ether_hdr));
                    struct route_table_entry *route = get_best_route(pending_ip->dest_addr);
                    
                    if (route) {
                        uint32_t lookup_ip = route->next_hop == 0 ? pending_ip->dest_addr : route->next_hop;
                        struct arp_table_entry *entry = get_arp_entry(lookup_ip);
                        
                        if (entry) {
                            memcpy(((struct ether_hdr *)packet)->ethr_dhost, entry->mac, 6);
                            get_interface_mac(route->interface, ((struct ether_hdr *)packet)->ethr_shost);
                            send_to_link(len, packet, route->interface);
                        }
                    }
                    free(packet);
                }
            }
            continue;
        }

        if (eth_type == 0x0800) {
            struct ip_hdr *ip_hdr = (struct ip_hdr *)(buf + sizeof(struct ether_hdr));

            char *router_ip = get_interface_ip(interface);
            if (ip_hdr->dest_addr == inet_addr(router_ip)) {
                if (ip_hdr->proto == IPPROTO_ICMP) {
                    struct icmp_hdr *icmp_hdr = (struct icmp_hdr *)(buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));
                    if (icmp_hdr->mtype == 8) {
                        send_icmp_error(buf, len, 0, 0, ip_hdr->source_addr);
                    }
                }
                continue;
            }

            uint16_t check = ip_hdr->checksum;
            check = ntohs(ip_hdr->checksum);
            ip_hdr->checksum = 0;
            uint16_t aux = checksum((uint16_t *)ip_hdr, sizeof(struct ip_hdr));
            if (check != aux) {
                continue;
            }

            if (ip_hdr->ttl <= 1) {
                send_icmp_error(buf, len, 11, 0, ip_hdr->source_addr);
                continue;
            }

            ip_hdr->ttl--;
            ip_hdr->checksum = 0;
            ip_hdr->checksum = htons(checksum((uint16_t *)ip_hdr, sizeof(struct ip_hdr)));

            struct route_table_entry *best_route = get_best_route(ip_hdr->dest_addr);
            if (!best_route) {
                send_icmp_error(buf, len, 3, 0, ip_hdr->source_addr);
                continue;
            }

            uint32_t arp_lookup_ip;
            if (best_route->next_hop == 0) {
                arp_lookup_ip = ip_hdr->dest_addr;
            } else {
                arp_lookup_ip = best_route->next_hop;
            }
            struct arp_table_entry *arp_entry = get_arp_entry(arp_lookup_ip);

            if (!arp_entry) {
                char *packet_copy = malloc(len);
                memcpy(packet_copy, buf, len);
                queue_enq(pending_packets, packet_copy);
                send_arp_request(arp_lookup_ip, best_route->interface);
                continue;
            }

            memcpy(eth_hdr->ethr_dhost, arp_entry->mac, 6);
            get_interface_mac(best_route->interface, eth_hdr->ethr_shost);
            send_to_link(len, buf, best_route->interface);
        }
    }

    return 0;
}