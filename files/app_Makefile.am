
bin_PROGRAMS = abcip wire_demo node_demo

abcip_SOURCES = \
conf.h conf.cc \
main.cc \
pcap_writer.cc pcap_writer.h

abcip_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src/common -I$(top_srcdir)/src/protos

abcip_LDADD = \
$(top_builddir)/src/protos/libproto.la \
$(top_builddir)/src/common/libcommon.la

wire_demo_SOURCES = wire_demo.cc
wire_demo_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src/common -I$(top_srcdir)/src/protos
wire_demo_LDADD = \
$(top_builddir)/src/protos/libproto.la \
$(top_builddir)/src/common/libcommon.la \
$(top_builddir)/src/protos/libproto.la \
$(top_builddir)/src/common/libcommon.la

node_demo_SOURCES = node_demo.cc
node_demo_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/src/common -I$(top_srcdir)/src/protos
node_demo_LDADD = \
$(top_builddir)/src/protos/libproto.la \
$(top_builddir)/src/common/libcommon.la \
$(top_builddir)/src/protos/libproto.la \
$(top_builddir)/src/common/libcommon.la
