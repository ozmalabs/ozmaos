function greeting(minutes) {
    if (minutes >= 300 && minutes < 720) return "Good morning";
    if (minutes >= 720 && minutes < 1080) return "Good afternoon";
    return "Good evening";
}
greeting;
