/* 

                  Firewall Builder Routing add-on

                 Copyright (C) 2004 Compal GmbH, Germany

  Author:  Tidei Maurizio     <fwbuilder-routing at compal.de>
  
  Permission is hereby granted, free of charge, to any person
  obtaining a copy of this software and associated documentation files
  (the "Software"), to deal in the Software without restriction,
  including without limitation the rights to use, copy, modify, merge,
  publish, distribute, sublicense, and/or sell copies of the Software,
  and to permit persons to whom the Software is furnished to do so,
  subject to the following conditions:

  The above copyright notice and this permission notice shall be
  included in all copies or substantial portions of the Software.

  THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
  EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
  MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
  NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
  BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
  ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
  CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
  SOFTWARE.

*/

#ifndef __ROUTINGCOMPILER_NFT_HH__
#define __ROUTINGCOMPILER_NFT_HH__


#include "fwcompiler/RoutingCompiler.h"
#include "fwbuilder/RuleElement.h"

#include <vector>
#include <string>

namespace libfwbuilder {
    class RuleElementRDst;
    class RuleElementRItf;
    class RuleElementRGtw;
};


namespace fwcompiler {

    // One compiled ip rule (policy-based routing). The driver
    // collects these from every rule set and address family pass,
    // checks priority uniqueness across the whole firewall and
    // emits one sorted "ip rule" section in the script.
    struct PrintedIPRule
    {
        int family;             // 4 or 6
        int priority;           // 0-32767, unique per family
        std::string ruleset;    // routing rule set the rule lives in
        std::string label;      // rule label for messages
        std::string text;       // complete generated script text
        bool uses_runtime_var;  // selects on a shell variable filled
                                // at activation time (W4.3); the
                                // driver then ships the
                                // fwb_get_provider_ip helper before
                                // the prolog so user prolog scripts
                                // can call it
    };


    class RoutingCompiler_nft : public RoutingCompiler {

    protected:
     
        /**
         * prints rule in some universal format (close to that visible
         * to user in the GUI). Used for debugging purposes. This method
         * calls RoutingCompiler::debugPrintRule
         */
        virtual std::string debugPrintRule(libfwbuilder::Rule *rule);

	/**
	 * processes rules with negation in Dst if it holds only one object
	 */
        DECLARE_ROUTING_RULE_PROCESSOR(singleDstNegation);

	/**
	 * processes rules with negation in Dst
	 */
        DECLARE_ROUTING_RULE_PROCESSOR(DstNegation);

	/**
	 * check if we have to install default route
	 */
        DECLARE_ROUTING_RULE_PROCESSOR(FindDefaultRoute);

        /**
         * Abort when one routing rule contains both address families.
         * Pure IPv4 rules stay on the IPv4 pass and pure IPv6 rules on
         * the IPv6 pass.
         */
        class rejectMixedAddressFamilies : public RoutingRuleProcessor
        {
        public:
            explicit rejectMixedAddressFamilies(const std::string &name)
                : RoutingRuleProcessor(name) {}
            virtual bool processNext();
        };

        /**
         * IPv6 destination, gateway, interface and link-local checks.
         * The shared IPv4 processors stay unchanged for the IPv4 pass.
         */
        class validateIPv6Route : public RoutingRuleProcessor
        {
        public:
            explicit validateIPv6Route(const std::string &name)
                : RoutingRuleProcessor(name) {}
            virtual bool processNext();
        };

        /**
         * Keep rules that belong to this compiler pass. Unlike the
         * shared DropIPv4/DropIPv6 processors, this does not strip
         * dual-stack interfaces out of RItf. The wanted family is
         * captured at construction so the filter does not depend on
         * cross-cast of the compiler pointer.
         */
        class keepMatchingAddressFamily : public RoutingRuleProcessor
        {
            bool want_ipv6;
        public:
            keepMatchingAddressFamily(const std::string &name, bool ipv6)
                : RoutingRuleProcessor(name), want_ipv6(ipv6) {}
            virtual bool processNext();
        };

        /**
	 * expand address range objects in destination
	 */
        DECLARE_ROUTING_RULE_PROCESSOR(addressRangesInDst);
        
        /**
         * remove duplicate rules
         */
	class PrintRule;
        class optimize3 : public RoutingRuleProcessor
        {
            std::map<std::string, bool> rules_seen_so_far;
            RoutingCompiler_nft::PrintRule *printRule;
            
        public:
                
            optimize3(const std::string &name) : RoutingRuleProcessor(name){
                printRule=nullptr;
            }
            virtual bool processNext();
        };
        friend class RoutingCompiler_nft::optimize3;

        /**
         *  eliminates duplicate objects in DST. Uses default comparison
         *  in eliminateDuplicatesInRE which compares IDs
         */
        class eliminateDuplicatesInDST : public eliminateDuplicatesInRE
        {
            
        public:
            
            eliminateDuplicatesInDST(const std::string &n) :
                eliminateDuplicatesInRE(n,libfwbuilder::RuleElementRDst::TYPENAME) {}
        };
        
        /**
         *  eliminates duplicate rules
         */
        class eliminateDuplicateRules : public RoutingRuleProcessor
        {
            std::map<std::string, std::string> rules_seen_so_far;
            std::map<std::string, std::string>::iterator rules_it;
            RoutingCompiler_nft::PrintRule *printRule;
            
        public:
                
            eliminateDuplicateRules(const std::string &name) : RoutingRuleProcessor(name){
                printRule=nullptr;
            }
            virtual bool processNext();
        };


	/**
	 *  prints single policy rule, assuming all groups have been
	 *  expanded, destination holds exactly one object, and this
	 *  object is not a group.  Negation should also have been taken
	 *  care of before this method is called.
         *
         *  This processor is not necessarily the last in the
         *  conveyor, so it should push rules back to tmp_queue (for
         *  example there could be progress indicator processor after
         *  this one)
	 */
        class PrintRule : public RoutingRuleProcessor
        {
            bool        print_once_on_top;
            std::string current_rule_label;

            virtual std::string _printAddr(libfwbuilder::Address  *o);
            
        public:

            PrintRule(const std::string &name);
            virtual bool processNext();

            std::string RoutingRuleToString(libfwbuilder::RoutingRule *r);
            std::string _printRGtw(libfwbuilder::RoutingRule *r);
            std::string _printRItf(libfwbuilder::RoutingRule *r);
            std::string _printRDst(libfwbuilder::RoutingRule *r);

        };
        friend class RoutingCompiler_nft::PrintRule;

        /**
         * Processes IPRule objects (policy-based routing, "ip rule").
         * This must be a plain BasicRuleProcessor rather than a
         * RoutingRuleProcessor: the shared Conveyor rule machinery
         * casts to RoutingRule, and IPRule objects live in the same
         * Routing rule sets next to RoutingRule objects. This
         * processor runs early, right after singleRuleFilter, and
         * pulls IPRule objects out of the stream before any
         * RoutingRule-specific processor can trip over them.
         * RoutingRule objects are passed through unchanged. Printed
         * ip rule commands are collected in the compiler member
         * printed_ip_rules instead of compiler->output so the
         * historical route output stays byte-identical.
         */
        class processIPRules : public BasicRuleProcessor
        {
        public:
            explicit processIPRules(const std::string &name)
                : BasicRuleProcessor(name) {}
            virtual bool processNext();
        };
        friend class RoutingCompiler_nft::processIPRules;

        bool compilingIPv6() const { return ipv6; }
        std::string routeAddPrefix() const;
        std::string activationCommand(const std::string &spec,
                                      const std::string &label);

        // Signal route types (RoutingRuleOptions "route_type") compile to
        // "ip route add <type> <dst> [metric N] [table T]"; the type
        // keyword replaces gateway, interface and onlink.
        static bool isSignalRouteType(const std::string &route_type);
        // Destination key for the shell state helpers: for a typed spec
        // ("unreachable 192.168.18.0/24") the prefix follows the type
        // keyword, otherwise it is the first spec token.
        static std::string routeDestinationOf(const std::string &spec);

        /**
         * Selects the iproute2 table this rule set compiles into. An
         * empty table name keeps the main table and the historical
         * command output. A named table requires a numeric table id
         * (1-252); the name must consist of letters, digits and
         * underscores only. When the firewall option manage_rt_tables
         * is set the generated commands and the rt_tables maintenance
         * use the table name, otherwise the plain numeric id.
         * Public: the driver calls this once per routing rule set.
         */
    public:
        void setRoutingTable(const std::string &table_name,
                             const std::string &table_id);
        bool usesNamedTable() const { return !routing_table_name.empty(); }
        const std::string &routingTableName() const {return routing_table_name; }
        const std::string &routingTableId() const { return routing_table_id; }
        // Keyword appended to every ip route command, e.g.
        // "table route_vpn". Empty for the main table.
        std::string routingTableKeyword() const;
        // Token passed to the shell helpers as the table argument:
        // "main" for the main table, name or numeric id otherwise.
        std::string routingTableToken() const;

    protected:
	virtual std::string myPlatformName();

        // These buffers are needed to collect output generated from the single ECMP rules belonging to one destination,
        // because all these routes have to be activated with a single ip command. So ECMP ip commands are built up gradually
        // during compilation and inserted in the shell script after all rules are processed.
        
        
        std::map< std::string, std::string> ecmp_rules_buffer; // sortedDstId+metric-->nexthops
        std::map< std::string, std::string> ecmp_comments_buffer; // sortedDstId+metric-->rule's info for the fw script
        bool have_default_route;
        bool defined_restore_script_output;
        std::string routing_table_name;
        std::string routing_table_id;
        bool routing_table_managed;

        std::vector<PrintedIPRule> printed_ip_rules;

    public:

        const std::vector<PrintedIPRule> &getPrintedIPRules() const
        { return printed_ip_rules; }

    public:

	RoutingCompiler_nft(libfwbuilder::FWObjectDatabase *_db,
                            libfwbuilder::Firewall *fw, bool ipv6_policy,
                            fwcompiler::OSConfigurator *_oscnf) :
        RoutingCompiler(_db, fw, ipv6_policy, _oscnf)
        {
            have_default_route = false;
            defined_restore_script_output = false;
            routing_table_managed = false;
        }


        virtual void verifyPlatform();
	virtual int  prolog();
	virtual void compile();
	virtual void epilog();	

    };


}

#endif
