<?php
// VULNERABLE: Set unlimited timeout
set_time_limit(0);
ini_set('max_execution_time', 0);

// Long-running operation
while(true) {
    // Process
}
?>
