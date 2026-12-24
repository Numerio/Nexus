# Copyright 2026, Dario Casalinuovo. All rights reserved.
# Distributed under the terms of the MIT License.
#
# Writes debian/changelog for the nexus-dkms package. A build without a CI
# number is stamped with the time of this run and its version is recorded in
# LOCAL_VERSION.

if(BUILD)
	set(_build "${BUILD}")
	file(REMOVE "${LOCAL_VERSION}")
else()
	string(TIMESTAMP _stamp "%Y%m%d%H%M%S" UTC)
	set(_build "local${_stamp}")
	file(WRITE "${LOCAL_VERSION}" "${_build}.${SHA}")
endif()

set(NEXUS_DEB_VERSION "${EPOCH}:${VERSION}+${_build}.${SHA}")
set(NEXUS_GIT_SHA "${SHA}")
set(NEXUS_DEB_DATE "${DATE}")
configure_file("${TEMPLATE}" "${CHANGELOG}" @ONLY)
