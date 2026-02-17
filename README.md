# Dataplane Router

This code implements a minimalistic software router written in C. It can forward IP packets, handle ARP requests and replies, and respond with ICMP errors.

## IP Packet Forwarding
Using the routing table, the program finds the longest matching prefix and based on that forwards packets to the next hop

## Best Route
In order to find the best route based on our destination IP we first sort the routing table by network address (prefix and mask) using qsort and the use binary search to find the match

## ARP Requests and Replies 
The program uses a queue to keep track of ARP requests and replies and uses them to map the IP addresses to their corresponding MAC ones

## ICMP Error Handling
Send ICMP errors based on the following issues it might encounter:
TTL expires (timeout), Host unreacheable

## Implementation
recv_from_any_link() receives the packets, and for packet forwarding there is send_to_link()

In order to make sure that the IP header wasn't corrupted in transit we use a checksum

If the MAC address of the next hop hasn't been found yet, the packet goes in the queue untill the ARP resolution is completed
