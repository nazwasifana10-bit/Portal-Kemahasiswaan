#ifndef FZ_AUTHENTICATION_IMPERSONATION_CONTEXT_HPP
#define FZ_AUTHENTICATION_IMPERSONATION_CONTEXT_HPP

#include <libfilezilla/impersonation.hpp>

namespace fz::authentication
{

struct impersonation_context
{
	native_string username;
	std::string uid;
	fz::native_string home;
	impersonation_token token{};
};

}

#endif // FZ_AUTHENTICATION_IMPERSONATION_CONTEXT_HPP
