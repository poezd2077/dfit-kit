import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from job_control import ProcessJobs

class ProcessTests(unittest.TestCase):
    def test_cancellation_stops_process_and_prevents_late_start(self):
        with tempfile.TemporaryDirectory() as folder:
            marker=Path(folder)/'started'
            script=Path(folder)/'worker.py'
            script.write_text('import json,sys,time\nfrom pathlib import Path\np=json.load(sys.stdin)\nPath(p["marker"]).touch()\ntime.sleep(30)\nprint(json.dumps({"status":200,"body":{"success":True}}))\n')
            jobs=ProcessJobs(str(script),1)
            self.assertEqual(jobs.cancel('late')[0],200)
            self.assertEqual(jobs.run('late',{},1)[0],409)
            result=[]
            task=threading.Thread(target=lambda:result.append(jobs.run('running',{'marker':str(marker)},35)))
            task.start()
            for _ in range(200):
                if marker.exists():break
                time.sleep(.01)
            self.assertTrue(marker.exists())
            self.assertEqual(jobs.run('overflow',{},1)[0],429)
            pid=jobs.active['running'].pid
            self.assertEqual(jobs.cancel('running')[0],200)
            task.join(3)
            self.assertFalse(task.is_alive())
            self.assertEqual(result[0][0],409)
            with self.assertRaises(ProcessLookupError):os.kill(pid,0)
            self.assertEqual(jobs.run('running',{},1)[0],409)

    def test_timeout_and_validation(self):
        with tempfile.TemporaryDirectory() as folder:
            script=Path(folder)/'worker.py';script.write_text('import time\ntime.sleep(30)\n')
            jobs=ProcessJobs(str(script))
            self.assertEqual(jobs.run('../bad',{},1)[0],400)
            self.assertEqual(jobs.run('timeout',{},.1)[0],504)
            self.assertEqual(jobs.active,{})

if __name__=='__main__':unittest.main()
