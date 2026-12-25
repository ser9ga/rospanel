package awg

// TransparentPort is the loopback-only Xray listener for decrypted AWG traffic.
const TransparentPort = 10866

// TransparentMark identifies decrypted packets routed to the local Xray socket.
const TransparentMark = "0x40000000"
