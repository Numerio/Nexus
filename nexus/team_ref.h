// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright 2026, Dario Casalinuovo. All rights reserved.
 */

#ifndef __VOS_NEXUS_TEAM_REF
#define __VOS_NEXUS_TEAM_REF

long	nexus_team_ref_ioctl(unsigned int cmd, unsigned long arg);
void	nexus_team_ref_team_exit(pid_t team);
int	nexus_team_ref_init(void);
void	nexus_team_ref_exit(void);

#endif
