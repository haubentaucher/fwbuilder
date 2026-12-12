/*

                          Firewall Builder

                 Copyright (C) 2008 NetCitadel, LLC

  Author:  Vadim Kurland     vadim@fwbuilder.org

  $Id$

  This program is free software which we release under the GNU General Public
  License. You may redistribute and/or modify this program under the terms
  of that license as published by the Free Software Foundation; either
  version 2 of the License, or (at your option) any later version.

  This program is distributed in the hope that it will be useful,
  but WITHOUT ANY WARRANTY; without even the implied warranty of
  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
  GNU General Public License for more details.

  To get a copy of the GNU General Public License, write to the Free Software
  Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA

*/

#include "config.h"
#include "global.h"
#include "utils.h"
#include "utils_no_qt.h"

#include "CompilerDriver.h"
#include "FWBSettings.h"
#include "FWWindow.h"
#include "FirewallInstallerUnx.h"
#include "events.h"
#include "instBatchOptionsDialog.h"
#include "instDialog.h"
#include "instOptionsDialog.h"

#include "fwbuilder/Resources.h"
#include "fwbuilder/FWObjectDatabase.h"
#include "fwbuilder/Firewall.h"
#include "fwbuilder/XMLTools.h"
#include "fwbuilder/Interface.h"
#include "fwbuilder/Management.h"

#include <errno.h>
#include <iostream>

#include <QTextCodec>
#include <QTimer>
#include <QMessageBox>
#include <QtDebug>


using namespace std;
using namespace libfwbuilder;

bool instDialog::runInstaller(Firewall *fw, bool installing_many_firewalls)
{
    cnf.fwobj = fw;
    cnf.maddr = "";

    // The install phase is split into "copy generated files to the
    // device" and "activate the policy on the device". Both flags come
    // from the checkbox columns of the selection table and are stored
    // in cnf for FirewallInstallerUnx::packInstallJobsList().
    cnf.copy_files = copy_fw_ids.count(fw->getId()) > 0;
    cnf.activate_policy = activate_fw_ids.count(fw->getId()) > 0;

    if (!cnf.copy_files && !cnf.activate_policy)
    {
        // Nothing left to do for this firewall, for example because
        // compilation failed and blockInstallForFirewall() unchecked
        // both columns afterwards.
        this->opCancelled(fw);
        QTimer::singleShot( 0, this, SLOT(mainLoopInstall()));
        return false;
    }

    if (fwbdebug)
        qDebug() << "instDialog::runInstaller: built-in installer"
                 << fw->getName().c_str()
                 << " cnf.user=" << cnf.user;

    if (!getInstOptions(fw, installing_many_firewalls))
    {
        QTimer::singleShot( 0, this, SLOT(mainLoopInstall()));
        this->opCancelled(fw);
        return false;
    }

//    args.clear();

/* need to save settings so that if the user just changed ssh/scp, the
 * wrapper will pick changes up
 */
    st->save();

    summary();

    if (checkSSHPathConfiguration(fw))
    {
        // Both steps need ssh access: copying runs scp, activating
        // runs the activation command over ssh.
        QString title;
        QString op_text;

        if (cnf.copy_files && cnf.activate_policy)
        {
            title = QObject::tr("Installing policy rules on firewall '%1'").
                    arg(QString::fromUtf8(fw->getName().c_str()));
            op_text = tr("Installing ...");
        } else if (cnf.copy_files)
        {
            title = QObject::tr("Copying policy files to firewall '%1'").
                    arg(QString::fromUtf8(fw->getName().c_str()));
            op_text = tr("Copying ...");
        } else
        {
            title = QObject::tr("Activating policy on firewall '%1'").
                    arg(QString::fromUtf8(fw->getName().c_str()));
            op_text = tr("Activating ...");
        }

        setTitle(1, title);

        currentSearchString = tr("Install firewall: ");
        currentFirewallsBar->setValue(install_list_initial_size -
                                      install_fw_list.size());
        currentProgressBar->reset();
        currentProgressBar->setFormat("%v/%m");

        QTreeWidgetItem* item = opListMapping[fw->getId()];
        assert(item!=NULL);

        currentFWLabel->setText(QString::fromUtf8(fw->getName().c_str()));
        m_dialog->fwWorkList->scrollToItem(item);
        setInProcessState(item);
        item->setText(1, op_text);
        currentLabel->setText(op_text);

        qApp->processEvents();

        addToLog("\n");

        if (fwbdebug)
            qDebug() << "instDialog::runInstaller:" << " cnf.user=" << cnf.user;

        if (installer!=NULL)
            delete installer;

        installer = new FirewallInstallerUnx(this, &cnf, fwb_prompt);

        if (!installer->packInstallJobsList(fw))
        {
            QTimer::singleShot( 0, this, SLOT(mainLoopInstall()));
            return false;
        }

        currentProgressBar->setValue(0);

        disconnect(currentStopButton, SIGNAL(clicked()));
        connect(currentStopButton, SIGNAL(clicked()),
                this, SLOT(stopInstall()));

        installer->runJobs();
    }
    else
    {
        opListMapping[fw->getId()]->setText(1, tr("Failure"));
        setFailureState(opListMapping[fw->getId()]);

        addToLog("Firewall policy installation failed\n");

        QTimer::singleShot( 0, this, SLOT(mainLoopInstall()));
    }
    return true;
}

void instDialog::stopInstall()
{
    currentStopButton->setEnabled(false);

    disconnect(currentStopButton, SIGNAL(clicked()));

    stopProcessFlag = true; // likely unused
    proc.terminate(); // try to close proc.
    QTimer::singleShot(1000, &proc, SLOT(kill())); //if it doesn't respond, kill it

    if (installer != NULL)
    {
        if (fwbdebug)
            qDebug() << "instDialog::stopInstall  killing installer";
        installer->terminate();
        delete installer;
        installer = NULL;
    }

    // to terminate whole install sequence rather than just current
    // process, clear the list.
    for (list<Firewall*>::iterator i=install_fw_list.begin();
         i!=install_fw_list.end(); ++i)
        opCancelled(*i);

    install_fw_list.clear();
    setFinishEnabled(currentPage(), true);
}

void instDialog::installerFinished(int ret_code, QProcess::ExitStatus status)
{
    if( fwbdebug) qDebug("instDialog::installerFinished "
                         "exit code = %d exit_status=%d",
                         ret_code, status);
    // run readFromStdout() and processEvents() to make sure all
    // events that pass output from the external installer script have
    // been processed. Otherwise the output from the next installer
    // pass in batch install mixes with the tail of the output from
    // the previous one.
    readFromStdout();
    qApp->processEvents();
    if (ret_code==0 && status==QProcess::NormalExit)
        installerSuccess();
    else
        installerError();
}

void instDialog::installerSuccess()
{
    opSuccess(cnf.fwobj);

    // The "last installed" timestamp means the policy was activated on
    // the device. Copying files alone must not mark the firewall as
    // installed, otherwise the execute step would not be preselected
    // on the next run.
    if (cnf.activate_policy)
    {
        QCoreApplication::postEvent(
            mw, new updateLastInstalledTimestampEvent(project->db()->getFileName().c_str(),
                                                      cnf.fwobj->getId()));
    }

    currentProgressBar->setValue(currentProgressBar->maximum());

    if (cnf.copy_files && cnf.activate_policy)
        addToLog("Firewall policy successfully installed\n");
    else if (cnf.copy_files)
        addToLog("Firewall policy files copied to the firewall\n");
    else
        addToLog("Firewall policy successfully activated\n");

    QTimer::singleShot( 1000, this, SLOT(mainLoopInstall()));
}

void instDialog::installerError()
{
    opError(cnf.fwobj);
    currentProgressBar->setValue(currentProgressBar->maximum());
    opListMapping[cnf.fwobj->getId()]->setText(1, tr("Failure"));

    addToLog("Firewall policy installation failed\n");

    QTimer::singleShot( 0, this, SLOT(mainLoopInstall()));
}

