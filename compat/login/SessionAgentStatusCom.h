#pragma once
#define kSessionAgentStatusMachServiceName "com.apple.SessionAgentStatus"
/* The login framework's session state (private to Apple, names from secd's use).  No session agent here: the state is always "none", so secd never exits for a logout. */
#define kSA_SessionStateChangedNotification "com.apple.sessionagent.sessionstatechanged"
typedef enum { kSA_state_none = 0, kSA_state_loggingout_pointofnoreturn = 4 } SASSessionState;
static inline SASSessionState SASSessionStateForUser(unsigned uid) { (void)uid; return kSA_state_none; }
